using System.Windows;
using Flow.Launcher.Plugin.Vaultwarden.Helpers;

namespace Flow.Launcher.Plugin.Vaultwarden.View
{
    /// <summary>
    ///     Asks for the master password, to unlock a vault or to confirm the use of a protected item.
    /// </summary>
    public partial class PasswordWindow : Window
    {
        #region Private Fields

        /// <summary>
        ///     Cancels the check when the window closes.
        /// </summary>
        private readonly CancellationTokenSource _cancellation = new();

        /// <summary>
        ///     Uses the password. Returns null on success, otherwise the message to show.
        /// </summary>
        private readonly Func<byte[], CancellationToken, Task<string?>> _submit;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the window.
        /// </summary>
        /// <param name="heading">What the password is needed for.</param>
        /// <param name="submit">Uses and clears the password. Returns null on success, otherwise the message to show.</param>
        public PasswordWindow(string heading, Func<byte[], CancellationToken, Task<string?>> submit)
        {
            _submit = submit;
            InitializeComponent();
            Heading.Text = heading;
            Loaded += OnLoaded;
        }

        #endregion

        #region Override Members

        /// <inheritdoc />
        protected override void OnClosed(EventArgs e)
        {
            Password.Clear();
            _cancellation.Cancel();
            base.OnClosed(e);
        }

        #endregion

        #region Event handlers

        /// <summary>
        ///     Uses the password.
        /// </summary>
        /// <param name="sender">The button.</param>
        /// <param name="e">The event arguments.</param>
        private async void OnContinueClick(object sender, RoutedEventArgs e)
        {
            if (Password.SecurePassword.Length == 0) return;

            var password = PasswordReader.ToUtf8(Password.SecurePassword);
            Password.Clear();
            Panel.IsEnabled = false;
            Status.Text = "Checking…";
            string? message;
            try
            {
                message = await _submit(password, _cancellation.Token);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                message = "Something went wrong. Try again.";
            }

            if (_cancellation.IsCancellationRequested) return;

            if (message is null)
            {
                DialogResult = true;
                return;
            }

            Status.Text = message;
            Panel.IsEnabled = true;
            Password.Focus();
        }

        /// <summary>
        ///     Brings the window to the front, because Flow has just closed its own.
        /// </summary>
        /// <param name="sender">The window.</param>
        /// <param name="e">The event arguments.</param>
        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            Activate();
            Password.Focus();
        }

        #endregion
    }
}
