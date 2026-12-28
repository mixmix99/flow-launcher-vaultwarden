using System.Diagnostics.CodeAnalysis;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     Checks and normalizes the address of a server.
    /// </summary>
    public static class ServerAddress
    {
        #region Public Methods

        #region TryParse

        /// <summary>
        ///     Reads a server address. Only HTTPS is accepted, except for a server on this computer.
        /// </summary>
        /// <param name="text">The typed address. "https://" may be left out.</param>
        /// <param name="address">The base address with a trailing slash, or null.</param>
        /// <returns>True if the address can be used.</returns>
        public static bool TryParse(string? text, [NotNullWhen(true)] out Uri? address)
        {
            address = null;
            if (string.IsNullOrWhiteSpace(text)) return false;

            var value = text.Trim();
            if (!value.Contains("://", StringComparison.Ordinal)) value = "https://" + value;
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.UserInfo.Length > 0) return false;
            if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) return false;

            address = new Uri(uri.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/");
            return true;
        }

        #endregion

        #endregion
    }
}
