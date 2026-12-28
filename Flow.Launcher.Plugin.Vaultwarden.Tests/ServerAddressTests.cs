using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks which server addresses are accepted.
    /// </summary>
    public class ServerAddressTests
    {
        #region Public Methods

        #region TryParse_SafeAddress_IsNormalized

        /// <summary>
        ///     HTTPS addresses and servers on this computer are accepted, and paths are kept.
        /// </summary>
        [Theory]
        [InlineData("vault.example.com", "https://vault.example.com/")]
        [InlineData(" https://vault.example.com/ ", "https://vault.example.com/")]
        [InlineData("https://example.com/vault?x=1#y", "https://example.com/vault/")]
        [InlineData("http://localhost:8080", "http://localhost:8080/")]
        public void TryParse_SafeAddress_IsNormalized(string text, string expected)
        {
            Assert.True(ServerAddress.TryParse(text, out var address));
            Assert.Equal(expected, address.ToString());
        }

        #endregion

        #region TryParse_UnsafeAddress_IsRefused

        /// <summary>
        ///     Unencrypted, incomplete and misleading addresses are refused.
        /// </summary>
        [Theory]
        [InlineData(null)]
        [InlineData("  ")]
        [InlineData("http://vault.example.com")]
        [InlineData("ftp://vault.example.com")]
        [InlineData("https://vault.example.com@evil.example")]
        public void TryParse_UnsafeAddress_IsRefused(string? text) => Assert.False(ServerAddress.TryParse(text, out _));

        #endregion

        #endregion
    }
}
