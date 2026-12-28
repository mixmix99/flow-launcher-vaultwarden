using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Tests what the settings panel shows and saves.
    /// </summary>
    public class SettingsViewModelTests
    {
        #region Public Methods

        #region Accounts_ShowTheirState

        /// <summary>
        ///     The panel tells accounts that only have to be unlocked from those that need a new sign-in.
        /// </summary>
        [Fact]
        public void Accounts_ShowTheirState()
        {
            string? stored = null;
            var store = new AccountStore(() => stored, value => stored = value);
            var viewModel = Create(store, new Settings(), () => { });
            Assert.True(viewModel.IsEmpty);

            store.Save(new VaultAccount { Name = "Private", Server = new Uri("https://vault.example.com/"), Email = "user@example.com", RefreshToken = "token" });
            store.Save(new VaultAccount { Name = "Work", Server = new Uri("https://example.org:8443/vault/"), Email = "user@example.org" });
            viewModel.Refresh();

            Assert.False(viewModel.IsEmpty);
            var active = viewModel.Accounts.Single(row => row.Account.Name == "Private");
            var ended = viewModel.Accounts.Single(row => row.Account.Name == "Work");
            Assert.Equal(("Locked", false, "user@example.com · vault.example.com"), (active.Status, active.IsSignedOut, active.Details));
            Assert.Equal(("Signed out, sign in again", true, "user@example.org · example.org:8443/vault"), (ended.Status, ended.IsSignedOut, ended.Details));
        }

        #endregion

        #region IsEmpty_UnreadableAccounts_IsFalse

        /// <summary>
        ///     Unreadable accounts are not shown as "no account yet".
        /// </summary>
        [Fact]
        public void IsEmpty_UnreadableAccounts_IsFalse()
        {
            var viewModel = Create(new AccountStore(() => "damaged", _ => { }), new Settings(), () => { });

            Assert.True(viewModel.IsUnreadable);
            Assert.False(viewModel.IsEmpty);
        }

        #endregion

        #region Save_OnlyAfterChange

        /// <summary>
        ///     The settings are only written if a value was changed.
        /// </summary>
        [Fact]
        public void Save_OnlyAfterChange()
        {
            var saves = 0;
            var settings = new Settings();
            var viewModel = Create(new AccountStore(() => null, _ => { }), settings, () => saves++);

            viewModel.Save();
            Assert.Equal(0, saves);

            settings.ShowUserNames = true;
            viewModel.Save();
            viewModel.Save();
            Assert.Equal(1, saves);
        }

        #endregion

        #region Times_Never_IsLastAndNotDefault

        /// <summary>
        ///     "Never" can be chosen for the lock and stays chosen. Both comfort options are off at first.
        /// </summary>
        [Fact]
        public void Times_Never_IsLastAndNotDefault()
        {
            Assert.Equal((15, false), (new Settings().LockAfterMinutes, new Settings().KeepUnlocked));

            var settings = new Settings { LockAfterMinutes = Settings.NeverLock };
            var viewModel = Create(new AccountStore(() => null, _ => { }), settings, () => { });

            Assert.Equal(Settings.NeverLock, settings.LockAfterMinutes);
            Assert.Equal(new SettingsViewModel.TimeOption(Settings.NeverLock, "Never"), viewModel.LockTimes[^1]);
            Assert.Equal(7, viewModel.LockTimes.Count);
        }

        #endregion

        #region Times_ContainCurrentValue

        /// <summary>
        ///     A time from an older version stays selectable, and one outside the limits is shown as it is used.
        /// </summary>
        [Fact]
        public void Times_ContainCurrentValue()
        {
            var settings = new Settings { LockAfterMinutes = 7, ClearClipboardSeconds = 9999 };
            var viewModel = Create(new AccountStore(() => null, _ => { }), settings, () => { });

            Assert.Contains(viewModel.LockTimes, option => option is { Value: 7, Name: "7 minutes" });
            Assert.Contains(viewModel.LockTimes, option => option is { Value: 1, Name: "1 minute" });
            Assert.Equal(300, settings.ClearClipboardSeconds);
            Assert.Contains(viewModel.ClipboardTimes, option => option.Value == 300);
        }

        #endregion

        #endregion

        #region Private Methods

        #region Create

        /// <summary>
        ///     Creates a view model.
        /// </summary>
        /// <param name="store">The account storage.</param>
        /// <param name="settings">The settings.</param>
        /// <param name="save">Saves the settings.</param>
        /// <returns>The view model.</returns>
        private static SettingsViewModel Create(AccountStore store, Settings settings, Action save) => new(store, new VaultService(store, "unused"), settings, save);

        #endregion

        #endregion
    }
}
