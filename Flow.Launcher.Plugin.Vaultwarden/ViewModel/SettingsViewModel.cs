using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;

namespace Flow.Launcher.Plugin.Vaultwarden.ViewModel
{
    /// <summary>
    ///     The settings panel: the accounts and what can be done with them.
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
        ///     The account storage.
        /// </summary>
        public AccountStore Store { get; }

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the view model.
        /// </summary>
        /// <param name="store">The account storage.</param>
        public SettingsViewModel(AccountStore store)
        {
            Store = store;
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
        ///     Removes an account from this computer.
        /// </summary>
        /// <param name="account">The account.</param>
        public void Remove(VaultAccount account)
        {
            Store.Remove(account.Id);
            Refresh();
        }

        #endregion

        #region Reset

        /// <summary>
        ///     Forgets all stored accounts.
        /// </summary>
        public void Reset()
        {
            Store.Reset();
            Refresh();
        }

        #endregion

        #endregion
    }
}
