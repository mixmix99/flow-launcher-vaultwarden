namespace Flow.Launcher.Plugin.Vaultwarden.Model
{
    /// <summary>
    ///     The persisted plugin settings (stored by Flow Launcher as JSON). Nothing readable about accounts may be added here.
    /// </summary>
    public class Settings
    {
        #region Public Properties

        /// <summary>
        ///     All accounts with their session tokens, protected with DPAPI for the current Windows user.
        /// </summary>
        public string? AccountsProtected { get; set; }

        #endregion
    }
}
