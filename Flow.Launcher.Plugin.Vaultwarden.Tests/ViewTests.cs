using System.Windows;
using System.Windows.Media;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.View;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Loads the views, because mistakes in XAML only show at runtime.
    /// </summary>
    public class ViewTests
    {
        #region Public Methods

        #region Views_Load_WithoutError

        /// <summary>
        ///     The sign-in window and the settings panel can be created and laid out.
        /// </summary>
        [Fact]
        public void Views_Load_WithoutError()
        {
            Exception? failure = null;
            var thread = new Thread(() => failure = Record.Exception(() =>
            {
                string? stored = null;
                var store = new AccountStore(() => stored, value => stored = value);
                store.Save(new VaultAccount { Name = "Test", Server = new Uri("https://vault.example.com/"), Email = "user@example.com" });

                var panel = new SettingsView(new SettingsViewModel(store, new VaultService(store, "unused"), new Settings(), () => { }));
                panel.Measure(new Size(800, 600));
                Assert.True(panel.DesiredSize.Height > 0);

                var window = new SignInWindow(new SignInViewModel(store));
                window.Measure(new Size(460, 600));

                // Flow's theme colors must reach the window, otherwise it is unreadable in dark mode.
                window.Resources["PopuBGColor"] = Brushes.Black;
                window.Resources["PopupTextColor"] = Brushes.White;
                Assert.Same(Brushes.Black, window.Background);
                Assert.Same(Brushes.White, window.Foreground);
                window.Close();

                var password = new PasswordWindow("Unlock", (_, _) => Task.FromResult<string?>(null));
                password.Measure(new Size(420, 400));
                password.Close();
            }));
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();

            Assert.Null(failure);
        }

        #endregion

        #endregion
    }
}
