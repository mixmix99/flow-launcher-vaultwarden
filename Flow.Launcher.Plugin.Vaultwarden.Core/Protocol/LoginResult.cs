namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     The answer of the server to a login.
    /// </summary>
    public abstract record LoginResult
    {
        #region Nested Records

        /// <summary>
        ///     The login succeeded.
        /// </summary>
        /// <param name="Tokens">The session tokens.</param>
        public sealed record Success(SessionTokens Tokens) : LoginResult;

        /// <summary>
        ///     The password was right, and a second factor is needed.
        /// </summary>
        /// <param name="Methods">The methods this plugin supports, preferred one first. Empty if the account only has others.</param>
        /// <param name="EmailHint">The shortened address email codes go to, or null.</param>
        public sealed record TwoFactorRequired(IReadOnlyList<TwoFactorMethod> Methods, string? EmailHint) : LoginResult;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Limits the results to the nested records.
        /// </summary>
        private LoginResult()
        {
        }

        #endregion
    }
}
