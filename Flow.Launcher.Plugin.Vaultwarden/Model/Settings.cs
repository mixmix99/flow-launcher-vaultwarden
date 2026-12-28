namespace Flow.Launcher.Plugin.Vaultwarden.Model
{
    /// <summary>
    ///     The persisted plugin settings (stored by Flow Launcher as JSON). Nothing readable about accounts may be added here.
    /// </summary>
    public class Settings
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The value of <see cref="LockAfterMinutes" /> that turns the automatic lock off. Not 0, so a missing number never does.
        /// </summary>
        public const int NeverLock = -1;

        #endregion

        #region Public Properties

        /// <summary>
        ///     All accounts with their session tokens, protected with DPAPI for the current Windows user.
        /// </summary>
        public string? AccountsProtected { get; set; }

        /// <summary>
        ///     After how many seconds a copied value is removed from the clipboard.
        /// </summary>
        public int ClearClipboardSeconds { get; set; } = 30;

        /// <summary>
        ///     Whether the vaults open without the master password when Flow starts. Off by default, because their keys are then stored,
        ///     protected only by the Windows account.
        /// </summary>
        public bool KeepUnlocked { get; set; }

        /// <summary>
        ///     After how many minutes without use the vaults are locked, or <see cref="NeverLock" />.
        /// </summary>
        public int LockAfterMinutes { get; set; } = 15;

        /// <summary>
        ///     Whether search rows show the user name. Off by default, because Flow writes the text of every opened row to its history
        ///     without encryption.
        /// </summary>
        public bool ShowUserNames { get; set; }

        #endregion

        #region Public Methods

        #region GetClipboardTime

        /// <summary>
        ///     Returns the time until the clipboard is cleared, within safe limits.
        /// </summary>
        /// <returns>The time.</returns>
        public TimeSpan GetClipboardTime() => TimeSpan.FromSeconds(Math.Clamp(ClearClipboardSeconds, 5, 300));

        #endregion

        #region GetLockTime

        /// <summary>
        ///     Returns the time until the vaults are locked, within safe limits.
        /// </summary>
        /// <returns>The time, or null if they are never locked automatically.</returns>
        public TimeSpan? GetLockTime() => LockAfterMinutes == NeverLock ? null : TimeSpan.FromMinutes(Math.Clamp(LockAfterMinutes, 1, 720));

        #endregion

        #endregion
    }
}
