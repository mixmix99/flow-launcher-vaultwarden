using System.ComponentModel;
using System.Windows;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Helpers;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.View
{
    /// <summary>
    ///     The sign-in window. Passwords and codes are entered here and never in Flow's query box.
    /// </summary>
    public partial class SignInWindow : Window
    {
        #region Private Fields

        /// <summary>
        ///     The view model.
        /// </summary>
        private readonly SignInViewModel _viewModel;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the window.
        /// </summary>
        /// <param name="viewModel">The view model, disposed when the window closes.</param>
        public SignInWindow(SignInViewModel viewModel)
        {
            _viewModel = viewModel;
            DataContext = viewModel;
            InitializeComponent();
            viewModel.Completed += OnCompleted;
            viewModel.PropertyChanged += OnViewModelChanged;
        }

        #endregion

        #region Override Members

        /// <inheritdoc />
        protected override void OnClosed(EventArgs e)
        {
            _viewModel.Completed -= OnCompleted;
            _viewModel.PropertyChanged -= OnViewModelChanged;
            Password.Clear();
            Code.Clear();
            _viewModel.Dispose();
            base.OnClosed(e);
        }

        #endregion

        #region Event handlers

        /// <summary>
        ///     Closes the window after the sign-in.
        /// </summary>
        /// <param name="sender">The view model.</param>
        /// <param name="e">The event arguments.</param>
        private void OnCompleted(object? sender, EventArgs e) => DialogResult = true;

        /// <summary>
        ///     Sends the password or the code.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private async void OnContinueClick(object sender, RoutedEventArgs e)
        {
            if (_viewModel.IsTwoFactorStep)
            {
                var code = Code.Text;
                Code.Clear();
                await _viewModel.SubmitCodeAsync(code);
                return;
            }

            var password = PasswordReader.ToUtf8(Password.SecurePassword);
            Password.Clear();
            await _viewModel.StartAsync(password);
        }

        /// <summary>
        ///     Has a code sent by email.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private async void OnSendCodeClick(object sender, RoutedEventArgs e)
        {
            _viewModel.SelectedMethod = TwoFactorMethod.Email;
            await _viewModel.SendEmailCodeAsync();
        }

        /// <summary>
        ///     Switches to the code step and sets the focus.
        /// </summary>
        /// <param name="sender">The view model.</param>
        /// <param name="e">The event arguments.</param>
        private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
        {
            SendCode.Visibility = _viewModel.Methods.Any(method => method.Value == TwoFactorMethod.Email) ? Visibility.Visible : Visibility.Collapsed;
            if (!_viewModel.IsTwoFactorStep || !_viewModel.IsReady) return;

            PasswordStep.Visibility = Visibility.Collapsed;
            Dispatcher.BeginInvoke(() => Code.Focus());
        }

        #endregion
    }
}
