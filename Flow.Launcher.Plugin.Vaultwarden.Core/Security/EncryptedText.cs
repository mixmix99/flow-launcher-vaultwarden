using System.Security.Cryptography;
using System.Text;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     Decrypts the encrypted texts of the vault. They start with a number for their format. Integrity is always checked before
    ///     anything is decrypted, and formats without such a check are refused.
    /// </summary>
    internal static class EncryptedText
    {
        #region Public Methods

        #region Decrypt

        /// <summary>
        ///     Decrypts a text.
        /// </summary>
        /// <param name="text">The encrypted text.</param>
        /// <param name="key">The key.</param>
        /// <returns>The data and its content type, if the format has one.</returns>
        public static (byte[] Data, string? ContentType) Decrypt(string text, SymmetricKey key)
        {
            if (text.StartsWith("7.", StringComparison.Ordinal)) return CoseMessage.Decrypt(Convert.FromBase64String(text[2..]), key);

            var parts = text.StartsWith("2.", StringComparison.Ordinal) ? text[2..].Split('|') : [];
            if (parts.Length != 3 || key.Algorithm != SymmetricKey.AesCbcHmac) throw new CryptographicException("The format is not supported.");

            return (DecryptCbc(Convert.FromBase64String(parts[0]), Convert.FromBase64String(parts[1]), Convert.FromBase64String(parts[2]), key), null);
        }

        #endregion

        #region DecryptFile

        /// <summary>
        ///     Decrypts the content of a file. It has the same formats as a text, but as bytes: the first byte is the format.
        /// </summary>
        /// <param name="file">The encrypted file.</param>
        /// <param name="key">The key.</param>
        /// <returns>The content.</returns>
        public static byte[] DecryptFile(byte[] file, SymmetricKey key)
        {
            const int ivEnd = 17, macEnd = 49;
            if (file is [7, ..]) return CoseMessage.Decrypt(file[1..], key).Data;
            if (file is not [2, ..] || file.Length <= macEnd || key.Algorithm != SymmetricKey.AesCbcHmac) throw new CryptographicException("The format is not supported.");

            return DecryptCbc(file.AsSpan(1, ivEnd - 1), file.AsSpan(macEnd), file.AsSpan(ivEnd, macEnd - ivEnd), key);
        }

        #endregion

        #region DecryptKey

        /// <summary>
        ///     Decrypts a key that is protected with another key.
        /// </summary>
        /// <param name="text">The encrypted key.</param>
        /// <param name="key">The protecting key.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey DecryptKey(string text, SymmetricKey key)
        {
            var (data, contentType) = Decrypt(text, key);
            try
            {
                return contentType == CoseMessage.KeyContentType ? SymmetricKey.FromCose(data) : SymmetricKey.FromBytes(data);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        #endregion

        #region DecryptKey

        /// <summary>
        ///     Decrypts the key of an organization, which is protected with the user's key pair.
        /// </summary>
        /// <param name="text">The encrypted key.</param>
        /// <param name="privateKey">The user's private key.</param>
        /// <returns>The key.</returns>
        public static SymmetricKey DecryptKey(string text, RSA privateKey)
        {
            // The format is given by the server: 4 is OAEP with SHA-1, 3 is OAEP with SHA-256.
            var padding = text.StartsWith("4.", StringComparison.Ordinal) ? RSAEncryptionPadding.OaepSHA1 : text.StartsWith("3.", StringComparison.Ordinal) ? RSAEncryptionPadding.OaepSHA256 : null;
            if (padding is null) throw new CryptographicException("The format is not supported.");

            var data = privateKey.Decrypt(Convert.FromBase64String(text[2..]), padding);
            try
            {
                return SymmetricKey.FromBytes(data);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        #endregion

        #region DecryptText

        /// <summary>
        ///     Decrypts a text to a string.
        /// </summary>
        /// <param name="text">The encrypted text.</param>
        /// <param name="key">The key.</param>
        /// <returns>The string.</returns>
        public static string DecryptText(string text, SymmetricKey key)
        {
            var (data, _) = Decrypt(text, key);
            var result = Encoding.UTF8.GetString(data);
            CryptographicOperations.ZeroMemory(data);
            return result;
        }

        #endregion

        #endregion

        #region Private Methods

        #region DecryptCbc

        /// <summary>
        ///     Checks the integrity and decrypts AES-256-CBC with HMAC-SHA256.
        /// </summary>
        /// <param name="iv">The initialization vector.</param>
        /// <param name="encrypted">The encrypted data.</param>
        /// <param name="mac">The authentication code.</param>
        /// <param name="key">The key.</param>
        /// <returns>The data.</returns>
        private static byte[] DecryptCbc(ReadOnlySpan<byte> iv, ReadOnlySpan<byte> encrypted, ReadOnlySpan<byte> mac, SymmetricKey key)
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.MacKey);
            hmac.AppendData(iv);
            hmac.AppendData(encrypted);
            if (!CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), mac)) throw new CryptographicException("The integrity check failed.");

            using var aes = Aes.Create();
            aes.Key = key.EncryptionKey;
            return aes.DecryptCbc(encrypted, iv);
        }

        #endregion

        #endregion
    }
}
