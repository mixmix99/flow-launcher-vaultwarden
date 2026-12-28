using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     Derives the master key and the login hash from the master password, exactly as the official clients do.
    /// </summary>
    public static class MasterKey
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The size of the master key and the login hash in bytes.
        /// </summary>
        private const int KeySize = 32;

        #endregion

        #region Public Methods

        #region ComputeLoginHash

        /// <summary>
        ///     Computes the hash that proves knowledge of the master password to the server. The server cannot get the master key or
        ///     the password from it.
        /// </summary>
        /// <param name="masterKey">The master key.</param>
        /// <param name="password">The master password in UTF-8.</param>
        /// <returns>The Base64 encoded login hash.</returns>
        public static string ComputeLoginHash(byte[] masterKey, byte[] password) =>
            Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(masterKey, password, 1, HashAlgorithmName.SHA256, KeySize));

        #endregion

        #region Derive

        /// <summary>
        ///     Derives the master key. It never leaves this computer.
        /// </summary>
        /// <param name="password">The master password in UTF-8.</param>
        /// <param name="email">The email address of the account, used as salt.</param>
        /// <param name="kdf">The derivation settings.</param>
        /// <returns>The master key. The caller clears it after use.</returns>
        /// <exception cref="CryptographicException">The derivation settings are not acceptable.</exception>
        public static byte[] Derive(byte[] password, string email, KdfSettings kdf)
        {
            if (!kdf.IsAcceptable()) throw new CryptographicException("The server sent unsafe key derivation settings.");

            var salt = Encoding.UTF8.GetBytes(email.Trim().ToLowerInvariant());
            return kdf.Type == KdfType.Pbkdf2Sha256
                ? Rfc2898DeriveBytes.Pbkdf2(password, salt, kdf.Iterations, HashAlgorithmName.SHA256, KeySize)
                : DeriveArgon2Id(password, SHA256.HashData(salt), kdf);
        }

        #endregion

        #endregion

        #region Private Methods

        #region DeriveArgon2Id

        /// <summary>
        ///     Derives the master key with Argon2id.
        /// </summary>
        /// <param name="password">The master password in UTF-8.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="kdf">The derivation settings.</param>
        /// <returns>The master key.</returns>
        private static byte[] DeriveArgon2Id(byte[] password, byte[] salt, KdfSettings kdf)
        {
            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithIterations(kdf.Iterations)
                .WithMemoryAsKB(kdf.MemoryMib!.Value * 1024)
                .WithParallelism(kdf.Parallelism!.Value)
                .WithSalt(salt)
                .Build();

            var generator = new Argon2BytesGenerator();
            generator.Init(parameters);
            var key = new byte[KeySize];
            generator.GenerateBytes(password, key);
            return key;
        }

        #endregion

        #endregion
    }
}
