using System.Formats.Cbor;
using System.Security.Cryptography;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     Decrypts COSE_Encrypt0 messages (RFC 9052), the format of newer accounts. The ciphers come from .NET.
    /// </summary>
    internal static class CoseMessage
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The content type of a COSE key.
        /// </summary>
        public const string KeyContentType = "101";

        /// <summary>
        ///     The namespace of item contents. It keeps a message made for another purpose from being accepted.
        /// </summary>
        private const long DataEnvelope = 2;

        /// <summary>
        ///     The header that holds the namespace.
        /// </summary>
        private const long NamespaceHeader = -80002;

        /// <summary>
        ///     The size of the authentication tag in bytes.
        /// </summary>
        private const int TagSize = 16;

        #endregion

        #region Public Methods

        #region Decrypt

        /// <summary>
        ///     Decrypts a message.
        /// </summary>
        /// <param name="message">The encoded message.</param>
        /// <param name="key">The key.</param>
        /// <param name="isEnvelope">Whether it must be an item content made for exactly this key.</param>
        /// <returns>The data and its content type.</returns>
        public static (byte[] Data, string? ContentType) Decrypt(byte[] message, SymmetricKey key, bool isEnvelope = false)
        {
            var reader = new CborReader(message, CborConformanceMode.Lax);
            if (reader.PeekState() == CborReaderState.Tag) reader.ReadTag();
            reader.ReadStartArray();
            var header = reader.ReadByteString();
            byte[] nonce = [];
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                if (reader.ReadInt64() == 5) nonce = reader.ReadByteString();
                else reader.SkipValue();
            }

            reader.ReadEndMap();
            var encrypted = reader.ReadByteString();
            var (algorithm, contentType, keyId, purpose) = ReadHeader(header);
            if (algorithm != key.Algorithm) throw new CryptographicException("The message does not belong to this key.");
            if (isEnvelope && (purpose != DataEnvelope || keyId is null || key.KeyId is null || !keyId.AsSpan().SequenceEqual(key.KeyId))) throw new CryptographicException("The message was made for another purpose or key.");

            var writer = new CborWriter(CborConformanceMode.Lax);
            writer.WriteStartArray(3);
            writer.WriteTextString("Encrypt0");
            writer.WriteByteString(header);
            writer.WriteByteString([]);
            writer.WriteEndArray();
            var authenticated = writer.Encode();

            var data = algorithm switch
            {
                SymmetricKey.Aes256Gcm => DecryptGcm(key.EncryptionKey, nonce, encrypted, authenticated),
                SymmetricKey.XAes256Gcm => DecryptXAes(key.EncryptionKey, nonce, encrypted, authenticated),
                _ => throw new CryptographicException("The algorithm is not supported.")
            };
            return (contentType?.EndsWith("-padded", StringComparison.Ordinal) == true ? RemovePadding(data) : data, contentType);
        }

        #endregion

        #region DecryptXAes

        /// <summary>
        ///     Decrypts XAES-256-GCM (C2SP): derives a one-time AES-256 key from the first half of the nonce, then uses AES-256-GCM.
        /// </summary>
        /// <param name="key">The key.</param>
        /// <param name="nonce">The nonce of 24 bytes.</param>
        /// <param name="encrypted">The encrypted data with the tag at the end.</param>
        /// <param name="authenticated">The additional authenticated data.</param>
        /// <returns>The data.</returns>
        public static byte[] DecryptXAes(byte[] key, byte[] nonce, byte[] encrypted, byte[] authenticated)
        {
            if (nonce.Length != 24) throw new CryptographicException("The nonce has a wrong size.");

            using var aes = Aes.Create();
            aes.Key = key;
            var block = aes.EncryptEcb(new byte[16], PaddingMode.None);
            var subKey = new byte[16];
            for (var index = 0; index < 16; index++) subKey[index] = (byte)((block[index] << 1) | (index < 15 ? block[index + 1] >> 7 : 0));
            if ((block[0] & 0x80) != 0) subKey[15] ^= 0x87;

            var derived = new byte[32];
            try
            {
                for (var part = 0; part < 2; part++)
                {
                    var input = new byte[16];
                    input[1] = (byte)(part + 1);
                    input[2] = (byte)'X';
                    nonce.AsSpan(0, 12).CopyTo(input.AsSpan(4));
                    for (var index = 0; index < 16; index++) input[index] ^= subKey[index];
                    aes.EncryptEcb(input, derived.AsSpan(part * 16, 16), PaddingMode.None);
                }

                return DecryptGcm(derived, nonce[12..], encrypted, authenticated);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
                CryptographicOperations.ZeroMemory(subKey);
            }
        }

        #endregion

        #region RemovePadding

        /// <summary>
        ///     Removes the padding. The last byte tells its length.
        /// </summary>
        /// <param name="data">The padded data.</param>
        /// <returns>The data.</returns>
        public static byte[] RemovePadding(byte[] data)
        {
            if (data.Length == 0 || data[^1] == 0 || data[^1] > data.Length) throw new CryptographicException("The padding is invalid.");
            return data[..^data[^1]];
        }

        #endregion

        #endregion

        #region Private Methods

        #region DecryptGcm

        /// <summary>
        ///     Decrypts AES-256-GCM.
        /// </summary>
        /// <param name="key">The key.</param>
        /// <param name="nonce">The nonce of 12 bytes.</param>
        /// <param name="encrypted">The encrypted data with the tag at the end.</param>
        /// <param name="authenticated">The additional authenticated data.</param>
        /// <returns>The data.</returns>
        private static byte[] DecryptGcm(byte[] key, byte[] nonce, byte[] encrypted, byte[] authenticated)
        {
            if (nonce.Length != 12 || encrypted.Length < TagSize) throw new CryptographicException("The message is incomplete.");

            using var aes = new AesGcm(key, TagSize);
            var data = new byte[encrypted.Length - TagSize];
            aes.Decrypt(nonce, encrypted.AsSpan(0, data.Length), encrypted.AsSpan(data.Length), data, authenticated);
            return data;
        }

        #endregion

        #region ReadHeader

        /// <summary>
        ///     Reads the protected header.
        /// </summary>
        /// <param name="header">The encoded header.</param>
        /// <returns>Algorithm, content type, key id and namespace.</returns>
        private static (long Algorithm, string? ContentType, byte[]? KeyId, long Purpose) ReadHeader(byte[] header)
        {
            var reader = new CborReader(header, CborConformanceMode.Lax);
            long algorithm = 0, purpose = 0;
            string? contentType = null;
            byte[]? keyId = null;
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                switch (reader.ReadInt64())
                {
                    case 1: algorithm = reader.ReadInt64(); break;
                    case 3: contentType = reader.PeekState() == CborReaderState.TextString ? reader.ReadTextString() : reader.ReadInt64().ToString(); break;
                    case 4: keyId = reader.ReadByteString(); break;
                    case NamespaceHeader: purpose = reader.ReadInt64(); break;
                    default: reader.SkipValue(); break;
                }
            }

            return (algorithm, contentType, keyId, purpose);
        }

        #endregion

        #endregion
    }
}
