using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks the encrypted account storage.
    /// </summary>
    public class AccountStoreTests
    {
        #region Private Fields

        /// <summary>
        ///     The stored text, as it would be in the settings file.
        /// </summary>
        private string? _stored;

        #endregion

        #region Public Methods

        #region Save_ExistingAccount_IsReplaced

        /// <summary>
        ///     Saving an account again replaces it, and others stay.
        /// </summary>
        [Fact]
        public void Save_ExistingAccount_IsReplaced()
        {
            var store = CreateStore();
            var first = CreateAccount("first");
            store.Save(first);
            store.Save(CreateAccount("second"));
            store.Save(new VaultAccount { Id = first.Id, DeviceId = first.DeviceId, Name = "renamed", Server = first.Server, Email = first.Email, RefreshToken = "new" });

            Assert.True(store.TryLoad(out var accounts));
            Assert.Equal(["renamed", "second"], accounts.Select(account => account.Name));
            Assert.Equal(first.DeviceId, accounts[0].DeviceId);
        }

        #endregion

        #region Save_StoredText_ContainsNothingReadable

        /// <summary>
        ///     Name, server, email address and token cannot be found in the stored text, neither directly nor after Base64 decoding.
        /// </summary>
        [Fact]
        public void Save_StoredText_ContainsNothingReadable()
        {
            CreateStore().Save(CreateAccount("my-account"));

            var decoded = Encoding.Latin1.GetString(Convert.FromBase64String(_stored!));
            foreach (var secret in new[] { "my-account", "vault.example.com", "user@example.com", "refresh-secret", "Server", "Email" })
            {
                Assert.DoesNotContain(secret, _stored!, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(secret, decoded, StringComparison.OrdinalIgnoreCase);
            }
        }

        #endregion

        #region TryLoad_ChangedText_FailsAndKeepsIt

        /// <summary>
        ///     Changed text is refused as a whole, and it is not overwritten before the user resets it.
        /// </summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void TryLoad_ChangedText_FailsAndKeepsIt(bool validBase64)
        {
            var store = CreateStore();
            store.Save(CreateAccount("first"));
            var bytes = Convert.FromBase64String(_stored!);
            bytes[^10] ^= 1;
            var changed = _stored = validBase64 ? Convert.ToBase64String(bytes) : "not base64!";

            Assert.False(store.TryLoad(out var accounts));
            Assert.Empty(accounts);
            Assert.Throws<InvalidOperationException>(() => store.Save(CreateAccount("second")));
            Assert.Equal(changed, _stored);

            store.Reset();
            Assert.True(store.TryLoad(out _));
        }

        #endregion

        #region Remove_Account_IsGone

        /// <summary>
        ///     A removed account is gone.
        /// </summary>
        [Fact]
        public void Remove_Account_IsGone()
        {
            var store = CreateStore();
            var account = CreateAccount("first");
            store.Save(account);
            store.Remove(account.Id);

            Assert.True(store.TryLoad(out var accounts));
            Assert.Empty(accounts);
        }

        #endregion

        #endregion

        #region Private Methods

        #region CreateAccount

        /// <summary>
        ///     Creates a synthetic account.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The account.</returns>
        private static VaultAccount CreateAccount(string name) => new() { Name = name, Server = new Uri("https://vault.example.com/"), Email = "user@example.com", RefreshToken = "refresh-secret" };

        #endregion

        #region CreateStore

        /// <summary>
        ///     Creates a store on <see cref="_stored" />.
        /// </summary>
        /// <returns>The store.</returns>
        private AccountStore CreateStore() => new(() => _stored, value => _stored = value);

        #endregion

        #endregion
    }
}
