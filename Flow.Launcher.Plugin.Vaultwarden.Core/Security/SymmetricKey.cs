using System.Formats.Cbor;
using System.Security.Cryptography;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     A key of the vault, with the only algorithm it may be used for. Clears itself when disposed.
    /// </summary>
    internal sealed class SymmetricKey : IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     AES-256-CBC with HMAC-SHA256, the classic format. Not a COSE number.
        /// </summary>
        public const long AesCbcHmac = 0;

        /// <summary>
        ///     AES-256-GCM, with its COSE number.
        /// </summary>
        public const long Aes256Gcm = 3;

        /// <summary>
        ///     XAES-256-GCM, with the COSE number Bitwarden uses.
        /// </summary>
        public const long XAes256Gcm = -70010;

        /// <summary>
        ///     The size of an AES-256 or HMAC key in bytes.
        /// </summary>
        private const int KeySize = 32;

        #endregion

        #region Public Properties

        /// <summary>
        ///     The algorithm.
        /// </summary>
        public long Algorithm { get; }

        /// <summary>
        ///     The encryption key.
        /// </summary>
        public byte[] EncryptionKey { get; }

        /// <summary>
        ///     The id of a COSE key, or null.
        /// </summary>
        public byte[]? KeyId { get; }

        /// <summary>
        ///     The authentication key. Empty for algorithms that need none.
        /// </summary>
        public byte[] MacKey { get; }

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates a key.
        /// </summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="encryptionKey">The encryption key, owned by this object.</param>
        /// <param name="macKey">The authentication key, owned by this object.</param>
        /// <param name="keyId">The key id.</param>
        private SymmetricKey(long algorithm, byte[] encryptionKey, byte[] macKey, byte[]? keyId = null)
        {
            Algorithm = algorithm;
            EncryptionKey = encryptionKey;
            MacKey = macKey;
            KeyId = keyId;
        }

        /// <summary>
        ///     Clears the key.
        /// </summary>
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(EncryptionKey);
            CryptographicOperations.ZeroMemory(MacKey);
        }

        #endregion

        #region Public Methods

        #region Copy

        /// <summary>
        ///     Copies the key, so two owners can clear it independently.
        /// </summary>
        /// <returns>The copy.</returns>
        public SymmetricKey Copy() => new(Algorithm, [.. EncryptionKey], [.. MacKey], KeyId);

        #endregion

        #region FromBytes

        /// <summary>
        ///     Reads a decrypted key: 64 bytes are a classic key, anything else is a padded COSE key.
        /// </summary>
        /// <param name="data">The decrypted bytes.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey FromBytes(byte[] data) => data.Length == 2 * KeySize ? new SymmetricKey(AesCbcHmac, data[..KeySize], data[KeySize..]) : FromCose(CoseMessage.RemovePadding(data));

        #endregion

        #region FromCose

        /// <summary>
        ///     Reads a COSE key.
        /// </summary>
        /// <param name="data">The encoded key.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey FromCose(byte[] data)
        {
            var reader = new CborReader(data, CborConformanceMode.Lax);
            long algorithm = 0;
            byte[]? key = null, keyId = null;
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                switch (reader.ReadInt64())
                {
                    case 2: keyId = reader.ReadByteString(); break;
                    case 3: algorithm = reader.ReadInt64(); break;
                    case -1: key = reader.ReadByteString(); break;
                    default: reader.SkipValue(); break;
                }
            }

            if (key is not { Length: KeySize } || algorithm is not (Aes256Gcm or XAes256Gcm)) throw new CryptographicException("The key type is not supported.");
            return new SymmetricKey(algorithm, key, [], keyId);
        }

        #endregion

        #region FromStored

        /// <summary>
        ///     Reads a key written by <see cref="ToStored" />.
        /// </summary>
        /// <param name="data">The bytes.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey FromStored(byte[] data)
        {
            if (data is not { Length: > 0 }) throw new CryptographicException("The key is empty.");

            var content = data[1..];
            try
            {
                return data[0] switch
                {
                    0 when content.Length == 2 * KeySize => new SymmetricKey(AesCbcHmac, content[..KeySize], content[KeySize..]),
                    1 => FromCose(content),
                    _ => throw new CryptographicException("The key type is not supported.")
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(content);
            }
        }

        #endregion

        #region FromMasterKey

        /// <summary>
        ///     Expands the master key to the key that protects the user key.
        /// </summary>
        /// <param name="masterKey">The master key.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey FromMasterKey(byte[] masterKey) =>
            new(AesCbcHmac, HKDF.Expand(HashAlgorithmName.SHA256, masterKey, KeySize, "enc"u8.ToArray()), HKDF.Expand(HashAlgorithmName.SHA256, masterKey, KeySize, "mac"u8.ToArray()));

        #endregion

        #region ToStored

        /// <summary>
        ///     Writes the key: one byte for the kind (0 classic, 1 COSE), then the key. The caller protects and clears the bytes.
        /// </summary>
        /// <returns>The bytes.</returns>
        public byte[] ToStored()
        {
            if (Algorithm == AesCbcHmac) return [0, .. EncryptionKey, .. MacKey];

            var writer = new CborWriter();
            writer.WriteStartMap(KeyId is null ? 3 : 4);
            writer.WriteInt64(1);
            writer.WriteInt64(4);
            if (KeyId is not null)
            {
                writer.WriteInt64(2);
                writer.WriteByteString(KeyId);
            }

            writer.WriteInt64(3);
            writer.WriteInt64(Algorithm);
            writer.WriteInt64(-1);
            writer.WriteByteString(EncryptionKey);
            writer.WriteEndMap();
            var cose = writer.Encode();
            byte[] data = [1, .. cose];
            CryptographicOperations.ZeroMemory(cose);
            return data;
        }

        #endregion

        #endregion
    }
}
