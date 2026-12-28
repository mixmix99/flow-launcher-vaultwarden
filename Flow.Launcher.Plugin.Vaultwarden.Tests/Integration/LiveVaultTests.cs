using System.IO;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Integration
{
    /// <summary>
    ///     Loads, caches and synchronizes a vault from a real, local Vaultwarden.
    /// </summary>
    public sealed class LiveVaultTests : IDisposable
    {
        #region Private Fields

        /// <summary>
        ///     A new folder for the cache.
        /// </summary>
        private readonly string _folder = Path.Combine(Path.GetTempPath(), "vw-test-" + Guid.NewGuid().ToString("N"));

        /// <summary>
        ///     The stored accounts.
        /// </summary>
        private string? _stored;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Deletes the cache.
        /// </summary>
        public void Dispose()
        {
            if (Directory.Exists(_folder)) Directory.Delete(_folder, true);
        }

        #endregion

        #region Public Methods

        #region Vault_FullCycle_Works

        /// <summary>
        ///     The vault opens right after the sign-in, opens again from the file, picks up changes, and is deleted when the session is
        ///     revoked. Items of the user and of an organization can be read.
        /// </summary>
        [LiveFact]
        public async Task Vault_FullCycle_Works()
        {
            using var user = await TestAccount.CreateAsync(new KdfSettings(KdfType.Argon2Id, 3, 64, 4));
            await user.AddLoginAsync("Personal", "personal-password");
            await user.AddOrganizationLoginAsync("Shared", "shared-password");
            var store = new AccountStore(() => _stored, value => _stored = value);
            using var vaults = new VaultService(store, _folder);
            using var viewModel = new SignInViewModel(store, null, null, vaults) { Server = LiveFactAttribute.Server!.ToString(), Email = user.Email };

            await viewModel.StartAsync(user.Password);
            Assert.True(store.TryLoad(out var accounts), viewModel.Status);
            var account = Assert.Single(accounts);
            Assert.Equal(["Personal:personal-password:", "Shared:shared-password:Live organization"], Read(vaults, account));

            vaults.Lock();
            await vaults.UnlockAsync(account, user.Password, CancellationToken.None);
            Assert.Equal(2, Read(vaults, account).Count);

            await user.AddLoginAsync("Third", "third-password");
            await vaults.SyncAsync(account, CancellationToken.None);
            Assert.Contains("Third:third-password:", Read(vaults, account));

            var content = Enumerable.Range(0, 300_000).Select(value => (byte)value).ToArray();
            await user.AddFileAsync("Contract ä.pdf", content);
            await vaults.SyncAsync(account, CancellationToken.None);
            var item = vaults.Find(account.Id)!.Items.Single(candidate => candidate.Name == "Third");
            var file = Assert.Single(vaults.Find(account.Id)!.GetFiles(item));
            Assert.Equal("Contract ä.pdf", file.Name);
            Assert.Equal(content, await vaults.LoadFileAsync(account, item, file, CancellationToken.None));

            // Without its file, the vault is loaded with the stored session.
            vaults.Lock();
            File.Delete(Directory.GetFiles(_folder).Single());
            await vaults.UnlockAsync(account, user.Password, CancellationToken.None);
            Assert.Equal(3, Read(vaults, account).Count);

            await user.RevokeSessionsAsync();
            var exception = await Assert.ThrowsAsync<VaultException>(() => vaults.SyncAsync(account, CancellationToken.None));
            Assert.Equal(VaultError.SessionEnded, exception.Error);
            Assert.Null(vaults.Find(account.Id));
            Assert.Empty(Directory.GetFiles(_folder));
        }

        #endregion

        #endregion

        #region Private Methods

        #region Read

        /// <summary>
        ///     Reads names, passwords and organizations of all items.
        /// </summary>
        /// <param name="vaults">The vaults.</param>
        /// <param name="account">The account.</param>
        /// <returns>One text for each item.</returns>
        private static List<string> Read(VaultService vaults, VaultAccount account)
        {
            var vault = vaults.Find(account.Id);
            Assert.NotNull(vault);
            Assert.Equal(0, vault.UnreadableCount);
            return vault.Items.OrderBy(item => item.Name).Select(item => $"{item.Name}:{vault.Read(item, vault.GetFields(item).Single(field => field.Key == VaultField.Password))}:{item.Organization}").ToList();
        }

        #endregion

        #endregion
    }
}
