namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     Why a request to the server failed.
    /// </summary>
    public enum VaultError
    {
        /// <summary>
        ///     The server could not be reached.
        /// </summary>
        Unreachable,

        /// <summary>
        ///     Email address or master password is wrong.
        /// </summary>
        WrongCredentials,

        /// <summary>
        ///     The master password does not open the vault.
        /// </summary>
        WrongPassword,

        /// <summary>
        ///     The 2FA code is wrong, expired or already used.
        /// </summary>
        WrongCode,

        /// <summary>
        ///     The server refused the sign-in for another reason, for example a disabled account or an unconfirmed email address.
        /// </summary>
        Refused,

        /// <summary>
        ///     Too many attempts in a short time.
        /// </summary>
        RateLimited,

        /// <summary>
        ///     The session ended, a new sign-in is needed.
        /// </summary>
        SessionEnded,

        /// <summary>
        ///     The server does not accept this client version.
        /// </summary>
        ClientOutdated,

        /// <summary>
        ///     The answer is not what a Vaultwarden server sends, or its settings are unsafe.
        /// </summary>
        UnexpectedAnswer
    }
}
