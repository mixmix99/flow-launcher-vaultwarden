namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     The 2FA methods this plugin can use, with the numbers the server uses.
    /// </summary>
    public enum TwoFactorMethod
    {
        /// <summary>
        ///     A code from an authenticator app.
        /// </summary>
        Authenticator = 0,

        /// <summary>
        ///     A code sent by email.
        /// </summary>
        Email = 1,

        /// <summary>
        ///     A code typed by a YubiKey when it is touched.
        /// </summary>
        YubiKey = 3
    }
}
