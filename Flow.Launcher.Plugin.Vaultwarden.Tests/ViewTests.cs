using System.Windows;
using System.Windows.Controls;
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

                var settings = new Settings { LockAfterMinutes = 7 };
                var saves = 0;
                var panel = new SettingsView(new SettingsViewModel(store, new VaultService(store, "unused"), settings, () => saves++));
                panel.Measure(new Size(800, 1000));
                panel.Arrange(new Rect(0, 0, 800, 1000));
                Assert.True(panel.DesiredSize.Height > 0);

                // Showing the panel changes nothing, choosing a time saves it at once.
                var lockTime = (ComboBox)panel.FindName("LockTime");
                Assert.Equal(7, lockTime.SelectedValue);
                Assert.Equal(0, saves);
                lockTime.SelectedValue = 30;
                Assert.Equal(30, settings.LockAfterMinutes);
                Assert.Equal(1, saves);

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
