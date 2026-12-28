namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     A failed request. It never contains the server's answer, which may hold private data.
    /// </summary>
    /// <param name="error">The reason.</param>
    /// <param name="innerException">The technical cause, if any.</param>
    public class VaultException(VaultError error, Exception? innerException = null) : Exception($"Vault request failed: {error}", innerException)
    {
        #region Public Properties

        /// <summary>
        ///     The reason.
        /// </summary>
        public VaultError Error { get; } = error;

        #endregion

        #region Public Methods

        #region ToUserText

        /// <summary>
        ///     Explains the failure to the user.
        /// </summary>
        /// <returns>The text.</returns>
        public string ToUserText() => Error switch
        {
            VaultError.Unreachable => "The server cannot be reached. Check the address and your connection.",
            VaultError.WrongCredentials => "Email address or master password is wrong.",
            VaultError.WrongPassword => "The master password is wrong.",
            VaultError.WrongCode => "The code is wrong, expired or was already used. Try a new one.",
            VaultError.Refused => "The server refused the sign-in. Sign in to the web vault to see the reason.",
            VaultError.RateLimited => "Too many attempts. Wait a minute and try again.",
            VaultError.SessionEnded => "The session has ended. Sign in again.",
            VaultError.ClientOutdated => "The server does not accept this plugin version. Update the plugin.",
            _ => "The server sent an unexpected answer. Check that the address belongs to a Vaultwarden server."
        };

        #endregion

        #endregion
    }
}
