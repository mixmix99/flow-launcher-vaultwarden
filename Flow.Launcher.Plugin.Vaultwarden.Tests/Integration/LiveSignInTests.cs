using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Integration
{
    /// <summary>
    ///     Signs in to a real, local Vaultwarden through the view model of the sign-in window.
    /// </summary>
    public class LiveSignInTests
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The derivation settings of most test accounts.
        /// </summary>
        private static readonly KdfSettings Pbkdf2 = new(KdfType.Pbkdf2Sha256, 600_000);

        #endregion

        #region Private Fields

        /// <summary>
        ///     The stored accounts.
        /// </summary>
        private string? _stored;

        #endregion

        #region Public Methods

        #region Argon2Id_WithoutTwoFactor_SignsIn

        /// <summary>
        ///     An Argon2id account without 2FA signs in with the password alone.
        /// </summary>
        [LiveFact]
        public async Task Argon2Id_WithoutTwoFactor_SignsIn()
        {
            using var account = await TestAccount.CreateAsync(new KdfSettings(KdfType.Argon2Id, 3, 64, 4));
            using var viewModel = CreateViewModel(account);

            await viewModel.StartAsync(account.Password);

            Assert.Equal("Signed in.", viewModel.Status);
        }

        #endregion

        #region Authenticator_WrongThenRightCode_SignsIn

        /// <summary>
        ///     The authenticator code is required, a wrong one is refused, and the right one signs in. The session can then be renewed
        ///     without a code, until it is revoked.
        /// </summary>
        [LiveFact]
        public async Task Authenticator_WrongThenRightCode_SignsIn()
        {
            using var account = await TestAccount.CreateAsync(Pbkdf2);
            await account.EnableAuthenticatorAsync();
            using var viewModel = CreateViewModel(account);

            await viewModel.StartAsync(account.Password);
            Assert.True(viewModel.IsTwoFactorStep, viewModel.Status);
            Assert.Null(_stored);

            await viewModel.SubmitCodeAsync(account.GetCode(5));
            Assert.Null(_stored);
            Assert.Contains("wrong", viewModel.Status);

            await viewModel.SubmitCodeAsync(account.GetCode());
            Assert.Equal("Signed in.", viewModel.Status);

            var stored = LoadSingle();
            using var client = new VaultwardenClient(stored.Server);
            var tokens = await client.RefreshAsync(stored.RefreshToken, CancellationToken.None);
            Assert.NotEmpty(tokens.AccessToken);

            await account.RevokeSessionsAsync();
            var exception = await Assert.ThrowsAsync<VaultException>(() => client.RefreshAsync(tokens.RefreshToken, CancellationToken.None));
            Assert.Equal(VaultError.SessionEnded, exception.Error);
        }

        #endregion

        #region Email_CodeFromMail_SignsIn

        /// <summary>
        ///     The code is requested, arrives by email and signs in.
        /// </summary>
        [LiveFact]
        public async Task Email_CodeFromMail_SignsIn()
        {
            using var account = await TestAccount.CreateAsync(Pbkdf2);
            await account.EnableEmailAsync();
            var setupCode = await account.ReadEmailCodeAsync(null);
            using var viewModel = CreateViewModel(account);

            await viewModel.StartAsync(account.Password);
            Assert.True(viewModel.IsTwoFactorStep, viewModel.Status);
            Assert.Contains("A code was sent", viewModel.Status);

            await viewModel.SubmitCodeAsync(await account.ReadEmailCodeAsync(setupCode));
            Assert.Equal("Signed in.", viewModel.Status);
        }

        #endregion

        #region WrongPassword_IsRefused

        /// <summary>
        ///     A wrong password is refused with a clear message, and nothing is stored.
        /// </summary>
        [LiveFact]
        public async Task WrongPassword_IsRefused()
        {
            using var account = await TestAccount.CreateAsync(Pbkdf2);
            using var viewModel = CreateViewModel(account);

            await viewModel.StartAsync("wrong"u8.ToArray());

            Assert.Equal("Email address or master password is wrong.", viewModel.Status);
            Assert.Null(_stored);
        }

        #endregion

        #endregion

        #region Private Methods

        #region CreateStore

        /// <summary>
        ///     Creates a store on <see cref="_stored" />.
        /// </summary>
        /// <returns>The store.</returns>
        private AccountStore CreateStore() => new(() => _stored, value => _stored = value);

        #endregion

        #region CreateViewModel

        /// <summary>
        ///     Creates the view model of the sign-in window with the real client.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <returns>The view model.</returns>
        private SignInViewModel CreateViewModel(TestAccount account) => new(CreateStore()) { Server = LiveFactAttribute.Server!.ToString(), Email = account.Email };

        #endregion

        #region LoadSingle

        /// <summary>
        ///     Loads the only stored account.
        /// </summary>
        /// <returns>The account.</returns>
        private VaultAccount LoadSingle()
        {
            Assert.True(CreateStore().TryLoad(out var accounts));
            return Assert.Single(accounts);
        }

        #endregion

        #endregion
    }
}
