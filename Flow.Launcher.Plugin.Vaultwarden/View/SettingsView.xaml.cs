using System.Windows;
using System.Windows.Controls;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.View
{
    /// <summary>
    ///     The settings panel of the plugin.
    /// </summary>
    public partial class SettingsView : UserControl
    {
        #region Private Fields

        /// <summary>
        ///     The view model.
        /// </summary>
        private readonly SettingsViewModel _viewModel;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the panel.
        /// </summary>
        /// <param name="viewModel">The view model.</param>
        public SettingsView(SettingsViewModel viewModel)
        {
            _viewModel = viewModel;
            DataContext = viewModel;
            InitializeComponent();
        }

        #endregion

        #region Event handlers

        /// <summary>
        ///     Adds an account.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private void OnAddClick(object sender, RoutedEventArgs e) => SignIn(null);

        /// <summary>
        ///     Shows the current state and follows it while the panel is visible.
        /// </summary>
        /// <param name="sender">The panel.</param>
        /// <param name="e">The event arguments.</param>
        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            // Flow can load a panel twice without unloading it.
            _viewModel.Vaults.Changed -= OnVaultsChanged;
            _viewModel.Vaults.Changed += OnVaultsChanged;
            _viewModel.Refresh();
        }

        /// <summary>
        ///     Removes an account after a question.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private void OnRemoveClick(object sender, RoutedEventArgs e)
        {
            if ((sender as FrameworkElement)?.DataContext is not SettingsViewModel.AccountRow { Account: var account }) return;
            if (Confirm($"Remove \"{account.Name}\" from this computer? The vault on the server is not changed.")) Run(() => _viewModel.Remove(account));
        }

        /// <summary>
        ///     Forgets the unreadable accounts after a question.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private void OnResetClick(object sender, RoutedEventArgs e)
        {
            if (Confirm("Forget all stored accounts? You then have to sign in again. The vaults on the servers are not changed.")) Run(_viewModel.Reset);
        }

        /// <summary>
        ///     Saves changed settings.
        /// </summary>
        /// <param name="sender">The control.</param>
        /// <param name="e">The event arguments.</param>
        private void OnSettingChanged(object sender, RoutedEventArgs e) => Run(_viewModel.Save);

        /// <summary>
        ///     Signs in to an account again.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private void OnSignInClick(object sender, RoutedEventArgs e) => SignIn(((sender as FrameworkElement)?.DataContext as SettingsViewModel.AccountRow)?.Account);

        /// <summary>
        ///     Stops following the vaults, so they do not keep the panel in memory.
        /// </summary>
        /// <param name="sender">The panel.</param>
        /// <param name="e">The event arguments.</param>
        private void OnUnloaded(object sender, RoutedEventArgs e) => _viewModel.Vaults.Changed -= OnVaultsChanged;

        /// <summary>
        ///     Updates the state of the accounts after a vault was locked or unlocked, which can happen on any thread.
        /// </summary>
        /// <param name="sender">The vaults.</param>
        /// <param name="e">The event arguments.</param>
        private void OnVaultsChanged(object? sender, EventArgs e) => Dispatcher.InvokeAsync(_viewModel.Refresh);

        #endregion

        #region Private Methods

        #region Confirm

        /// <summary>
        ///     Asks before something is removed.
        /// </summary>
        /// <param name="question">The question.</param>
        /// <returns>True if the user agreed.</returns>
        private static bool Confirm(string question) =>
            MessageBox.Show(question, "Vaultwarden", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;

        #endregion

        #region Run

        /// <summary>
        ///     Runs something that can delete files, and tells the user if one is left.
        /// </summary>
        /// <param name="action">The action.</param>
        private void Run(Action action)
        {
            try
            {
                action();
            }
            catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
            {
                _viewModel.Refresh();
                MessageBox.Show("A file with vault data or a key is in use and could not be deleted. You can delete it yourself in the folder %LOCALAPPDATA%\\Flow.Launcher.Plugin.Vaultwarden.", "Vaultwarden", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        #endregion

        #region SignIn

        /// <summary>
        ///     Opens the sign-in window.
        /// </summary>
        /// <param name="account">The account to sign in again, or null for a new one.</param>
        private void SignIn(VaultAccount? account)
        {
            new SignInWindow(new SignInViewModel(_viewModel.Store, account, null, _viewModel.Vaults)) { Owner = Window.GetWindow(this) }.ShowDialog();
            _viewModel.Refresh();
        }

        #endregion

        #endregion
    }
}
