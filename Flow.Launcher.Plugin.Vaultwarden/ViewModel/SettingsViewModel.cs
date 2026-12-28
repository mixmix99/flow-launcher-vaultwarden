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
        #region Public Properties

        /// <summary>
        ///     The accounts.
        /// </summary>
        public IReadOnlyList<VaultAccount> Accounts { get; private set; } = [];

        /// <summary>
        ///     Whether the stored accounts cannot be read.
        /// </summary>
        public bool IsUnreadable { get; private set; }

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
            Accounts = accounts;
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
        ///     Saves the settings.
        /// </summary>
        public void Save() => _save();

        #endregion

        #endregion
    }
}
