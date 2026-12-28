namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     The tokens of a session. Not a record, so no generated text output can reveal them.
    /// </summary>
    /// <param name="accessToken">The token sent with each request.</param>
    /// <param name="refreshToken">The token that gets a new access token.</param>
    /// <param name="expiresAt">When the access token expires.</param>
    public sealed class SessionTokens(string accessToken, string refreshToken, DateTimeOffset expiresAt)
    {
        #region Public Properties

        /// <summary>
        ///     The token sent with each request. Kept in memory only.
        /// </summary>
        public string AccessToken { get; } = accessToken;

        /// <summary>
        ///     When the access token expires.
        /// </summary>
        public DateTimeOffset ExpiresAt { get; } = expiresAt;

        /// <summary>
        ///     The token that gets a new access token. Only stored protected.
        /// </summary>
        public string RefreshToken { get; } = refreshToken;

        #endregion
    }
}
