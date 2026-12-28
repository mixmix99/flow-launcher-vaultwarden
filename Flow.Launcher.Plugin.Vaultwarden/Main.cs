using System.Windows.Controls;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.View;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden
{
    /// <summary>
    ///     The Vaultwarden plugin. Accounts can be signed in; reading the vault is not implemented yet.
    /// </summary>
    public class Main : IAsyncPlugin, ISettingProvider
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The icon of all rows.
        /// </summary>
        private const string IconPath = "Images\\icon.png";

        #endregion

        #region Private Fields

        /// <summary>
        ///     The Flow API.
        /// </summary>
        private IPublicAPI _api = null!;

        /// <summary>
        ///     The account storage.
        /// </summary>
        private AccountStore _store = null!;

        #endregion

        #region Public Methods

        #region CreateSettingPanel

        /// <summary>
        ///     Creates the settings panel.
        /// </summary>
        /// <returns>The panel.</returns>
        public Control CreateSettingPanel() => new SettingsView(new SettingsViewModel(_store));

        #endregion

        #region InitAsync

        /// <summary>
        ///     Loads the settings.
        /// </summary>
        /// <param name="context">The plugin context.</param>
        /// <returns>A completed task.</returns>
        public Task InitAsync(PluginInitContext context)
        {
            _api = context.API;
            var settings = _api.LoadSettingJsonStorage<Settings>();
            _store = new AccountStore(() => settings.AccountsProtected, value =>
            {
                settings.AccountsProtected = value;
                _api.SaveSettingJsonStorage<Settings>();
            });

            return Task.CompletedTask;
        }

        #endregion

        #region QueryAsync

        /// <summary>
        ///     Shows the accounts, or how to add the first one.
        /// </summary>
        /// <param name="query">The query.</param>
        /// <param name="token">Cancelled when the user types on.</param>
        /// <returns>The rows.</returns>
        public Task<List<Result>> QueryAsync(Query query, CancellationToken token)
        {
            if (!_store.TryLoad(out var accounts)) return Task.FromResult<List<Result>>([Row("Stored accounts cannot be read", "Open the plugin settings to reset them")]);
            if (accounts is not { Count: > 0 }) return Task.FromResult<List<Result>>([Row("Add a Vaultwarden account", "Open the plugin settings and sign in")]);

            return Task.FromResult(accounts.Select(account => Row(account.Name, "Signed in. Searching the vault is not available yet.")).ToList());
        }

        #endregion

        #endregion

        #region Private Methods

        #region Row

        /// <summary>
        ///     Creates a row that opens Flow's settings.
        /// </summary>
        /// <param name="title">The title.</param>
        /// <param name="subTitle">The second line.</param>
        /// <returns>The row.</returns>
        private Result Row(string title, string subTitle) => new()
        {
            Title = title,
            SubTitle = subTitle,
            IcoPath = IconPath,
            Action = _ =>
            {
                _api.OpenSettingDialog();
                return true;
            }
        };

        #endregion

        #endregion
    }
}
