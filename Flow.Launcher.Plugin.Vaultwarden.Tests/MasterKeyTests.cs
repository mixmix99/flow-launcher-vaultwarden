using System.Security.Cryptography;
using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks the key derivation. The expected values were computed with Python's hashlib (PBKDF2) and with OpenSSL and Node.js
    ///     (Argon2id), so they do not depend on the libraries used here.
    /// </summary>
    public class MasterKeyTests
    {
        #region Public Methods

        #region Derive_Argon2Id_MatchesIndependentValue

        /// <summary>
        ///     Argon2id gives the expected master key.
        /// </summary>
        [Theory]
        [InlineData(3, 64, 4, "oMtH45Xsn8gSkx+zOh3Aw+zReKdoNxme079rRrZ6q1Q=")]
        [InlineData(2, 16, 1, "IcHFbzkriGGMU+ptzvvEdrLQJilR4ec3YL+GjjfKm8Q=")]
        public void Derive_Argon2Id_MatchesIndependentValue(int iterations, int memoryMib, int parallelism, string expected)
        {
            var key = MasterKey.Derive(Encoding.UTF8.GetBytes("correct horse battery"), "user@example.com", new KdfSettings(KdfType.Argon2Id, iterations, memoryMib, parallelism));

            Assert.Equal(expected, Convert.ToBase64String(key));
        }

        #endregion

        #region Derive_Pbkdf2_MatchesIndependentValue

        /// <summary>
        ///     PBKDF2 gives the expected master key and login hash, also for special characters and an unnormalized email address.
        /// </summary>
        [Theory]
        [InlineData("correct horse battery", "RypMsSSGZjfgy2vaP9InaBTpOvEpdUifAS5BADYZNQ8=", "8dNZ/m+RYnytYFqQbU6pk9DVX26soFQl2e+eLZSaGwU=")]
        [InlineData("Pässwörd 🔑", "qWFBHW4dt+KE2miAb5Xu5Rm0K7vdaal2KLKZZbDSuHI=", "JfiZtaQ7gBG23RBdpsTMBSI1jZdD+/cO7zlCXs1lsuc=")]
        public void Derive_Pbkdf2_MatchesIndependentValue(string password, string expectedKey, string expectedHash)
        {
            var bytes = Encoding.UTF8.GetBytes(password);
            var key = MasterKey.Derive(bytes, " User@Example.com ", new KdfSettings(KdfType.Pbkdf2Sha256, 600_000));

            Assert.Equal(expectedKey, Convert.ToBase64String(key));
            Assert.Equal(expectedHash, MasterKey.ComputeLoginHash(key, bytes));
        }

        #endregion

        #region Derive_UnsafeSettings_Throws

        /// <summary>
        ///     Settings that are too weak, too expensive or unknown are refused.
        /// </summary>
        [Theory]
        [InlineData(0, 4_999, null, null)]
        [InlineData(0, 10_000_001, null, null)]
        [InlineData(1, 1, 64, 4)]
        [InlineData(1, 3, 15, 4)]
        [InlineData(1, 3, 4_096, 4)]
        [InlineData(1, 3, 64, 0)]
        [InlineData(1, 3, null, null)]
        [InlineData(2, 600_000, null, null)]
        public void Derive_UnsafeSettings_Throws(int type, int iterations, int? memoryMib, int? parallelism) =>
            Assert.Throws<CryptographicException>(() => MasterKey.Derive([1], "user@example.com", new KdfSettings((KdfType)type, iterations, memoryMib, parallelism)));

        #endregion

        #endregion
    }
}
