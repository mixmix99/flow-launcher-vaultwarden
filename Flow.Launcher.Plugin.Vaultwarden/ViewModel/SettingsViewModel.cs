using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Model;

namespace Flow.Launcher.Plugin.Vaultwarden.ViewModel
{
    /// <summary>
    ///     The settings panel: the accounts, what can be done with them, and the times for locking and clearing.
    /// </summary>
    public sealed class SettingsViewModel : BaseModel
    {
        #region Nested Records

        /// <summary>
        ///     An account with its current state.
        /// </summary>
        /// <param name="Account">The account.</param>
        /// <param name="IsUnlocked">Whether its vault is open.</param>
        public sealed record AccountRow(VaultAccount Account, bool IsUnlocked)
        {
            /// <summary>
            ///     The email address and the server.
            /// </summary>
            public string Details => $"{Account.Email} · {Account.Server.Authority}{Account.Server.AbsolutePath.TrimEnd('/')}";

            /// <summary>
            ///     Whether the session has ended, so the user has to sign in again.
            /// </summary>
            public bool IsSignedOut => Account.RefreshToken.Length == 0;

            /// <summary>
            ///     The state in words.
            /// </summary>
            public string Status => IsSignedOut ? "Signed out, sign in again" : IsUnlocked ? "Unlocked" : "Locked";
        }

        /// <summary>
        ///     A time to choose.
        /// </summary>
        /// <param name="Value">The minutes or seconds.</param>
        /// <param name="Name">The text.</param>
        public sealed record TimeOption(int Value, string Name);

        #endregion

        #region Public Properties

        /// <summary>
        ///     The accounts.
        /// </summary>
        public IReadOnlyList<AccountRow> Accounts { get; private set; } = [];

        /// <summary>
        ///     The times after which copied values can be cleared.
        /// </summary>
        public IReadOnlyList<TimeOption> ClipboardTimes { get; }

        /// <summary>
        ///     Whether there is no account yet.
        /// </summary>
        public bool IsEmpty { get; private set; }

        /// <summary>
        ///     Whether the stored accounts cannot be read.
        /// </summary>
        public bool IsUnreadable { get; private set; }

        /// <summary>
        ///     The times after which the vaults can be locked.
        /// </summary>
        public IReadOnlyList<TimeOption> LockTimes { get; }

        /// <summary>
        ///     The settings.
        /// </summary>
        public Settings Settings { get; }

        /// <summary>
        ///     The account storage.
        /// </summary>
        public AccountStore Store { get; }

        /// <summary>
        ///     The vaults.
        /// </summary>
        public VaultService Vaults { get; }

        #endregion

        #region Private Fields

        /// <summary>
        ///     Saves the settings.
        /// </summary>
        private readonly Action _save;

        /// <summary>
        ///     The values that are already saved.
        /// </summary>
        private (int Lock, int Clipboard, bool UserNames, bool KeepUnlocked) _saved;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the view model.
        /// </summary>
        /// <param name="store">The account storage.</param>
        /// <param name="vaults">The vaults.</param>
        /// <param name="settings">The settings.</param>
        /// <param name="save">Saves the settings.</param>
        public SettingsViewModel(AccountStore store, VaultService vaults, Settings settings, Action save)
        {
            Store = store;
            Vaults = vaults;
            Settings = settings;
            _save = save;

            // Values outside the limits would not be used as shown.
            settings.LockAfterMinutes = settings.GetLockTime() is { } lockTime ? (int)lockTime.TotalMinutes : Settings.NeverLock;
            settings.ClearClipboardSeconds = (int)settings.GetClipboardTime().TotalSeconds;
            LockTimes = [.. CreateOptions(settings.LockAfterMinutes, "minute", 1, 5, 15, 30, 60, 240), new TimeOption(Settings.NeverLock, "Never")];
            ClipboardTimes = CreateOptions(settings.ClearClipboardSeconds, "second", 10, 20, 30, 60, 120);
            _saved = GetValues();
            Refresh();
        }

        #endregion

        #region Public Methods

        #region Refresh

        /// <summary>
        ///     Loads the accounts again.
        /// </summary>
        public void Refresh()
        {
            IsUnreadable = !Store.TryLoad(out var accounts);
            IsEmpty = !IsUnreadable && accounts is not { Count: > 0 };
            Accounts = accounts.ConvertAll(account => new AccountRow(account, Vaults.Find(account.Id) is not null));
            OnPropertyChanged(string.Empty);
        }

        #endregion

        #region Remove

        /// <summary>
        ///     Removes an account with its cached vault from this computer.
        /// </summary>
        /// <param name="account">The account.</param>
        public void Remove(VaultAccount account)
        {
            Vaults.Remove(account.Id);
            Refresh();
        }

        #endregion

        #region Reset

        /// <summary>
        ///     Forgets all stored accounts and cached vaults.
        /// </summary>
        public void Reset()
        {
            Vaults.Reset();
            Refresh();
        }

        #endregion

        #region Save

        /// <summary>
        ///     Saves the settings if they were changed.
        /// </summary>
        /// <exception cref="System.IO.IOException">The settings are saved, but a stored key could not be deleted.</exception>
        public void Save()
        {
            if (_saved == GetValues()) return;

            var isKeepChanged = _saved.KeepUnlocked != Settings.KeepUnlocked;
            _saved = GetValues();
            _save();
            if (isKeepChanged) Vaults.SetKeepsKeys(Settings.KeepUnlocked);
        }

        #endregion

        #endregion

        #region Private Methods

        #region CreateOptions

        /// <summary>
        ///     Builds the times to choose from. The current time is always one of them.
        /// </summary>
        /// <param name="current">The current time.</param>
        /// <param name="unit">The unit in singular.</param>
        /// <param name="values">The usual times.</param>
        /// <returns>The times in ascending order.</returns>
        private static List<TimeOption> CreateOptions(int current, string unit, params int[] values) =>
            values.Append(current).Where(value => value > 0).Distinct().Order().Select(value => new TimeOption(value, value == 1 ? $"1 {unit}" : $"{value} {unit}s")).ToList();

        #endregion

        #region GetValues

        /// <summary>
        ///     Reads the values the panel can change.
        /// </summary>
        /// <returns>The values.</returns>
        private (int Lock, int Clipboard, bool UserNames, bool KeepUnlocked) GetValues() => (Settings.LockAfterMinutes, Settings.ClearClipboardSeconds, Settings.ShowUserNames, Settings.KeepUnlocked);

        #endregion

        #endregion
    }
}
