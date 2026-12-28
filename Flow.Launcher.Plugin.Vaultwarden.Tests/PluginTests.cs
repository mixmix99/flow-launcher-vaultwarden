using System.IO;
using System.Net;
using System.Text;
using System.Windows.Threading;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Helpers;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.Results;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks the rows, the automatic lock and the clipboard content.
    /// </summary>
    public class PluginTests
    {
        #region Public Methods

        #region AutoLock_WithoutUse_Locks

        /// <summary>
        ///     The vaults are locked only after the set time without use.
        /// </summary>
        [Fact]
        public void AutoLock_WithoutUse_Locks()
        {
            var locked = 0;
            using var autoLock = new AutoLock(() => TimeSpan.FromMinutes(5), () => locked++);

            autoLock.Check(Environment.TickCount64 + 4 * 60_000);
            Assert.Equal(0, locked);
            autoLock.Check(Environment.TickCount64 + 6 * 60_000);
            Assert.Equal(1, locked);
        }

        #endregion

        #region AutoLock_Never_DoesNotLock

        /// <summary>
        ///     Leaving the computer locks the vaults, unless the user turned the automatic lock off.
        /// </summary>
        [Fact]
        public void AutoLock_Never_DoesNotLock()
        {
            var locked = 0;
            var settings = new Settings();
            using var autoLock = new AutoLock(settings.GetLockTime, () => locked++);
            autoLock.LockWhenAway();
            Assert.Equal(1, locked);

            settings.LockAfterMinutes = Settings.NeverLock;
            autoLock.LockWhenAway();
            autoLock.Check(Environment.TickCount64 + 24 * 3_600_000L);
            Assert.Equal(1, locked);

            // A missing or wrong number must not turn the lock off.
            settings.LockAfterMinutes = 0;
            Assert.Equal(TimeSpan.FromMinutes(1), settings.GetLockTime());
        }

        #endregion

        #region CleanFileName_UnsafeNames_StayInFolder

        /// <summary>
        ///     A file name from the vault cannot lead to another folder or hide its real type.
        /// </summary>
        [Theory]
        [InlineData("report.pdf", "report.pdf")]
        [InlineData("..\\..\\evil.exe", "_.._evil.exe")]
        [InlineData("C:/x", "C__x")]
        [InlineData("fdp.\u202Eexe", "fdp._exe")]
        [InlineData("...", "file")]
        public void CleanFileName_UnsafeNames_StayInFolder(string name, string expected) => Assert.Equal(expected, VaultActions.CleanFileName(name));

        #endregion

        #region Clipboard_Content_IsMarked

        /// <summary>
        ///     Copied secrets carry the marks that keep them out of the clipboard history, the cloud and clipboard managers.
        /// </summary>
        [Fact]
        public void Clipboard_Content_IsMarked()
        {
            var data = SecretClipboard.CreateData("secret");

            Assert.Equal("secret", data.GetText());
            foreach (var format in new[] { "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" })
                Assert.Equal(new byte[4], ((MemoryStream)data.GetData(format, false)!).ToArray());
        }

        #endregion

        #region OpenWebsite_OnlyWebAddresses

        /// <summary>
        ///     Only web addresses can be opened, because others could start programs.
        /// </summary>
        [Theory]
        [InlineData("https://example.com", true)]
        [InlineData("example.com/login", true)]
        [InlineData("file:///C:/Windows/System32/calc.exe", false)]
        [InlineData("androidapp://com.example", false)]
        [InlineData("ms-settings://x", false)]
        public void OpenWebsite_OnlyWebAddresses(string address, bool expected) => Assert.Equal(expected, VaultActions.IsWebsite(address, out _));

        #endregion

        #region Search_Rows_NeverContainSecrets

        /// <summary>
        ///     A locked vault only offers to unlock. An open one is searched by name and user name, and no row or menu contains a secret.
        /// </summary>
        [Fact]
        public async Task Search_Rows_NeverContainSecrets()
        {
            var folder = Path.Combine(Path.GetTempPath(), "vw-test-" + Guid.NewGuid().ToString("N"));
            string? stored = null;
            var store = new AccountStore(() => stored, value => stored = value);
            var account = new VaultAccount { Name = "Test", Server = new Uri("https://vault.example.com/"), Email = VaultBuilder.Email, RefreshToken = "refresh-secret" };
            store.Save(account);
            var server = new FakeServer().Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "1").Answer(HttpStatusCode.OK, new VaultBuilder().AddLogin("GitHub", "octocat", "password-plain", note: "Recovery is with Alice", website: "https://github.example/login?token=secret-plain", files: [new { id = "f", fileName = "", sizeName = "1 KB" }]).AddLogin("Mail", "someone", "password-plain", note: "github is linked here").AddLogin("Protected", "third", "password-plain", reprompt: true, note: "Alice too").Build());
            try
            {
                using var vaults = new VaultService(store, folder, address => new VaultwardenClient(address, server));
                var api = FlowApi.Create();
                var settings = new Settings();
                var search = new VaultSearch(api, vaults, new VaultActions(api, settings, store, vaults, Dispatcher.CurrentDispatcher), settings, "icon");
                List<Result> Find(string text) => search.Search([account], text, "vw " + text, CancellationToken.None);

                Assert.Equal(["Unlock Test"], Find("git").Select(row => row.Title));

                await vaults.UnlockAsync(account, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None);
                Assert.Equal(["GitHub", "Mail"], Find("git").Select(row => row.Title));
                Assert.Equal(["Mail"], Find("someone").Select(row => row.Title));
                Assert.Equal(["Lock vaults"], Find("lock").Select(row => row.Title));
                Assert.Equal(["GitHub"], Find("alice").Select(row => row.Title));
                Assert.Equal(["GitHub"], Find("github.example/login").Select(row => row.Title));
                Assert.Equal(["GitHub"], Find("alice octocat").Select(row => row.Title));
                Assert.Empty(Find("al"));
                Assert.Equal("github.example", Find("octocat")[0].SubTitle);
                Assert.Equal(["GitHub", "Mail", "Protected", "Lock vaults", "Sync vaults"], Find("").Select(row => row.Title));

                Assert.DoesNotContain(Find(""), row => row.SubTitle.Contains("octocat"));
                settings.ShowUserNames = true;
                Assert.Equal("github.example · octocat", Find("git")[0].SubTitle);

                var menu = search.BuildMenu((VaultSearch.Entry)Find("git")[0].ContextData);
                Assert.Equal(["Copy Username", "Copy Password", "Copy One-time code", "Open website", "Copy Website", "Copy Hidden field", "Copy Text field", "Copy Notes", "Save file Unnamed file"], menu.OrderByDescending(row => row.Score).Select(row => row.Title));
                Assert.Equal("octocat", menu[0].SubTitle);
                Assert.Equal(menu.Count, menu.Select(row => row.Glyph?.Glyph).Distinct().Count());
                Assert.DoesNotContain(menu, row => row.Glyph is null);
                foreach (var row in menu.Concat(Find("")))
                    Assert.DoesNotContain("-plain", string.Join('|', row.Title, row.SubTitle, row.CopyText, row.AutoCompleteText, row.TitleToolTip, row.SubTitleToolTip).Replace("text-plain", string.Empty).Replace("https://github.example/login?token=secret-plain", string.Empty));
            }
            finally
            {
                if (Directory.Exists(folder)) Directory.Delete(folder, true);
            }
        }

        #endregion

        #endregion
    }
}
