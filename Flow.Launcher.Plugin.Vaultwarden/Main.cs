using System.IO;
using System.Windows;
using System.Windows.Controls;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Helpers;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.Results;
using Flow.Launcher.Plugin.Vaultwarden.View;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden
{
    /// <summary>
    ///     The Vaultwarden plugin: unlocks the vaults, searches them and copies values.
    /// </summary>
    public class Main : IAsyncPlugin, ISettingProvider, IContextMenu, IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The icon of all rows.
        /// </summary>
        private const string IconPath = "Images\\icon.png";

        #endregion

        #region Private Fields

        /// <summary>
        ///     What the rows do.
        /// </summary>
        private VaultActions _actions = null!;

        /// <summary>
        ///     The Flow API.
        /// </summary>
        private IPublicAPI _api = null!;

        /// <summary>
        ///     Locks the vaults automatically.
        /// </summary>
        private AutoLock _autoLock = null!;

        /// <summary>
        ///     The search.
        /// </summary>
        private VaultSearch _search = null!;

        /// <summary>
        ///     The settings.
        /// </summary>
        private Settings _settings = null!;

        /// <summary>
        ///     The account storage.
        /// </summary>
        private AccountStore _store = null!;

        /// <summary>
        ///     The vaults.
        /// </summary>
        private VaultService _vaults = null!;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Clears the keys and a copied secret when Flow closes.
        /// </summary>
        public void Dispose()
        {
            _autoLock.Dispose();
            _vaults.Dispose();
            _actions.Dispose();
            GC.SuppressFinalize(this);
        }

        #endregion

        #region Public Methods

        #region CreateSettingPanel

        /// <summary>
        ///     Creates the settings panel.
        /// </summary>
        /// <returns>The panel.</returns>
        public Control CreateSettingPanel() => new SettingsView(new SettingsViewModel(_store, _vaults, _settings, () => _api.SaveSettingJsonStorage<Settings>()));

        #endregion

        #region InitAsync

        /// <summary>
        ///     Loads the settings, and opens the vaults if the user wants to stay unlocked.
        /// </summary>
        /// <param name="context">The plugin context.</param>
        /// <returns>A task that ends when the plugin is ready.</returns>
        public async Task InitAsync(PluginInitContext context)
        {
            _api = context.API;
            _settings = _api.LoadSettingJsonStorage<Settings>();
            _store = new AccountStore(() => _settings.AccountsProtected, value =>
            {
                _settings.AccountsProtected = value;
                _api.SaveSettingJsonStorage<Settings>();
            });

            // The local profile is not synchronized to other computers.
            _vaults = new VaultService(_store, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Flow.Launcher.Plugin.Vaultwarden"));
            _actions = new VaultActions(_api, _settings, _store, _vaults, Application.Current.Dispatcher);
            _search = new VaultSearch(_api, _vaults, _actions, _settings, IconPath);
            _autoLock = new AutoLock(_settings.GetLockTime, _vaults.Lock);
            await Task.Run(OpenVaults);
        }

        #endregion

        #region LoadContextMenus

        /// <summary>
        ///     Builds the menu of a row.
        /// </summary>
        /// <param name="selectedResult">The row.</param>
        /// <returns>The rows of the menu.</returns>
        public List<Result> LoadContextMenus(Result selectedResult)
        {
            _autoLock.Touch();
            return selectedResult.ContextData is VaultSearch.Entry entry ? _search.BuildMenu(entry) : [];
        }

        #endregion

        #region QueryAsync

        /// <summary>
        ///     Searches the vaults, or shows how to unlock or add one.
        /// </summary>
        /// <param name="query">The query.</param>
        /// <param name="token">Cancelled when the user types on.</param>
        /// <returns>The rows.</returns>
        public Task<List<Result>> QueryAsync(Query query, CancellationToken token)
        {
            _autoLock.Touch();
            if (!_store.TryLoad(out var accounts)) return Task.FromResult<List<Result>>([SettingsRow("Stored accounts cannot be read", "Open the plugin settings to reset them")]);
            if (accounts is not { Count: > 0 }) return Task.FromResult<List<Result>>([SettingsRow("Add a Vaultwarden account", "Open the plugin settings and sign in")]);

            return Task.Run(() => _search.Search(accounts, query.Search.Trim(), $"{query.ActionKeyword} {query.Search}", token), token);
        }

        #endregion

        #endregion

        #region Private Methods

        #region OpenVaults

        /// <summary>
        ///     Opens the vaults with their stored keys, or deletes keys that are left although the option is off.
        /// </summary>
        private void OpenVaults()
        {
            try
            {
                _vaults.SetKeepsKeys(_settings.KeepUnlocked);
                _vaults.OpenWithStoredKeys();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // The vaults stay locked. Left keys are deleted at the next start.
            }
        }

        #endregion

        #region SettingsRow

        /// <summary>
        ///     Creates a row that opens Flow's settings.
        /// </summary>
        /// <param name="title">The title.</param>
        /// <param name="subTitle">The second line.</param>
        /// <returns>The row.</returns>
        private Result SettingsRow(string title, string subTitle) => new()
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
