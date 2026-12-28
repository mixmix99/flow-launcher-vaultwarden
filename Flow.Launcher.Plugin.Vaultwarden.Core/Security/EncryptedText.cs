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

            var iv = Convert.FromBase64String(parts[0]);
            var encrypted = Convert.FromBase64String(parts[1]);
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.MacKey);
            hmac.AppendData(iv);
            hmac.AppendData(encrypted);
            if (!CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), Convert.FromBase64String(parts[2]))) throw new CryptographicException("The integrity check failed.");

            using var aes = Aes.Create();
            aes.Key = key.EncryptionKey;
            return (aes.DecryptCbc(encrypted, iv), null);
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
    }
}
