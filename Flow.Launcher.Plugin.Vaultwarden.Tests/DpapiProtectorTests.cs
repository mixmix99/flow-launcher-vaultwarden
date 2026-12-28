using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Tests for <see cref="DpapiProtector" />.
    /// </summary>
    public class DpapiProtectorTests
    {
        #region Constants + Static Fields

        /// <summary>
        ///     Synthetic plain data.
        /// </summary>
        private static readonly byte[] Plain = Encoding.UTF8.GetBytes("synthetic test value");

        #endregion

        #region Public Methods

        #region Protect_HidesPlainData

        /// <summary>
        ///     The protected data does not contain the plain data.
        /// </summary>
        [Fact]
        public void Protect_HidesPlainData() =>
            Assert.Equal(-1, DpapiProtector.Protect(Plain, "settings").AsSpan().IndexOf(Plain));

        #endregion

        #region TryUnprotect_ChangedData_Fails

        /// <summary>
        ///     Changed data is rejected.
        /// </summary>
        [Fact]
        public void TryUnprotect_ChangedData_Fails()
        {
            var data = DpapiProtector.Protect(Plain, "settings");
            data[^1] ^= 1;

            Assert.False(DpapiProtector.TryUnprotect(data, "settings", out var result));
            Assert.Null(result);
        }

        #endregion

        #region TryUnprotect_OtherPurpose_Fails

        /// <summary>
        ///     Data protected for the settings cannot be read as cache data.
        /// </summary>
        [Fact]
        public void TryUnprotect_OtherPurpose_Fails() =>
            Assert.False(DpapiProtector.TryUnprotect(DpapiProtector.Protect(Plain, "settings"), "cache", out _));

        #endregion

        #region TryUnprotect_SamePurpose_ReturnsPlainData

        /// <summary>
        ///     Data comes back unchanged for the same purpose.
        /// </summary>
        [Fact]
        public void TryUnprotect_SamePurpose_ReturnsPlainData()
        {
            Assert.True(DpapiProtector.TryUnprotect(DpapiProtector.Protect(Plain, "settings"), "settings", out var result));
            Assert.Equal(Plain, result);
        }

        #endregion

        #endregion
    }
}
