using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     Protects data with Windows DPAPI, so only the current Windows user can read it. Each kind of data has its own purpose,
    ///     and data protected for one purpose cannot be read for another.
    /// </summary>
    public static class DpapiProtector
    {
        #region Constants + Static Fields

        /// <summary>
        ///     Prefix of the DPAPI entropy. It separates purposes and is not a secret.
        /// </summary>
        private const string EntropyPrefix = "Flow.Launcher.Plugin.Vaultwarden/v1/";

        #endregion

        #region Public Methods

        #region Protect

        /// <summary>
        ///     Protects data for the current Windows user.
        /// </summary>
        /// <param name="data">The plain data. The caller clears it afterwards.</param>
        /// <param name="purpose">What the data is used for, for example "settings".</param>
        /// <returns>The protected data.</returns>
        public static byte[] Protect(byte[] data, string purpose) =>
            ProtectedData.Protect(data, GetEntropy(purpose), DataProtectionScope.CurrentUser);

        #endregion

        #region TryUnprotect

        /// <summary>
        ///     Reads protected data. Fails for changed data, another Windows user or another purpose, so callers can tell this apart
        ///     from empty data.
        /// </summary>
        /// <param name="protectedData">The protected data.</param>
        /// <param name="purpose">The purpose given when protecting.</param>
        /// <param name="data">The plain data, or null if it cannot be read. The caller clears it after use.</param>
        /// <returns>True if the data could be read.</returns>
        public static bool TryUnprotect(byte[] protectedData, string purpose, [NotNullWhen(true)] out byte[]? data)
        {
            try
            {
                data = ProtectedData.Unprotect(protectedData, GetEntropy(purpose), DataProtectionScope.CurrentUser);
                return true;
            }
            catch (CryptographicException)
            {
                data = null;
                return false;
            }
        }

        #endregion

        #endregion

        #region Private Methods

        #region GetEntropy

        /// <summary>
        ///     Returns the DPAPI entropy of a purpose.
        /// </summary>
        /// <param name="purpose">The purpose.</param>
        /// <returns>The entropy bytes.</returns>
        private static byte[] GetEntropy(string purpose)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
            return Encoding.UTF8.GetBytes(EntropyPrefix + purpose);
        }

        #endregion

        #endregion
    }
}
