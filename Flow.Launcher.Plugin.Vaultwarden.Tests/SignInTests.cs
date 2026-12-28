using System.Net;
using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.SignIn;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks the sign-in against prepared server answers.
    /// </summary>
    public class SignInTests
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The refusal of a login that needs a second factor.
        /// </summary>
        private const string TwoFactor = """{"error":"invalid_grant","TwoFactorProviders":["1","0","7"],"TwoFactorProviders2":{"1":{"Email":"us***@example.com"},"0":null,"7":{}}}""";

        /// <summary>
        ///     The refusal of a wrong password.
        /// </summary>
        private const string WrongPassword = """{"message":"Username or password is incorrect. Try again","error":""}""";

        #endregion

        #region Private Fields

        /// <summary>
        ///     The fake server.
        /// </summary>
        private readonly FakeServer _server = new();

        /// <summary>
        ///     The stored accounts.
        /// </summary>
        private string? _stored;

        #endregion

        #region Public Methods

        #region Login_Refused_GivesReason

        /// <summary>
        ///     Refusals are told apart.
        /// </summary>
        [Theory]
        [InlineData(400, WrongPassword, VaultError.WrongCredentials)]
        [InlineData(400, """{"message":"This user has been disabled"}""", VaultError.Refused)]
        [InlineData(400, """{"error":"invalid_client_version"}""", VaultError.ClientOutdated)]
        [InlineData(400, "<html>", VaultError.UnexpectedAnswer)]
        [InlineData(200, "{}", VaultError.UnexpectedAnswer)]
        [InlineData(302, "", VaultError.UnexpectedAnswer)]
        [InlineData(429, "{}", VaultError.RateLimited)]
        [InlineData(502, "", VaultError.Unreachable)]
        public async Task Login_Refused_GivesReason(int status, string body, VaultError expected)
        {
            _server.Answer(HttpStatusCode.OK, FakeServer.Prelogin).Answer((HttpStatusCode)status, body);

            var exception = await Assert.ThrowsAsync<VaultException>(() => StartAsync("password"u8.ToArray()));

            Assert.Equal(expected, exception.Error);
        }

        #endregion

        #region Prelogin_UnsafeSettings_SendsNoHash

        /// <summary>
        ///     A server that asks for a weak derivation never receives a login hash.
        /// </summary>
        [Fact]
        public async Task Prelogin_UnsafeSettings_SendsNoHash()
        {
            _server.Answer(HttpStatusCode.OK, """{"kdf":0,"kdfIterations":1}""");

            await Assert.ThrowsAsync<VaultException>(() => StartAsync("password"u8.ToArray()));

            Assert.Single(_server.Requests);
        }

        #endregion

        #region Refresh_SessionRevoked_GivesReason

        /// <summary>
        ///     A revoked session is recognized.
        /// </summary>
        [Fact]
        public async Task Refresh_SessionRevoked_GivesReason()
        {
            _server.Answer(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""");
            using var client = CreateClient();

            var exception = await Assert.ThrowsAsync<VaultException>(() => client.RefreshAsync("old", CancellationToken.None));

            Assert.Equal(VaultError.SessionEnded, exception.Error);
        }

        #endregion

        #region Start_AnyResult_ClearsPasswordAndNeverSendsIt

        /// <summary>
        ///     The password buffer is cleared after success and failure, and the password is never sent.
        /// </summary>
        [Theory]
        [InlineData(200, FakeServer.Tokens)]
        [InlineData(400, WrongPassword)]
        public async Task Start_AnyResult_ClearsPasswordAndNeverSendsIt(int status, string body)
        {
            _server.Answer(HttpStatusCode.OK, FakeServer.Prelogin).Answer((HttpStatusCode)status, body);
            var password = "my-master-password"u8.ToArray();

            await Record.ExceptionAsync(() => StartAsync(password));

            Assert.All(password, value => Assert.Equal(0, value));
            var base64 = Convert.ToBase64String("my-master-password"u8.ToArray());
            Assert.All(_server.Requests, request =>
            {
                Assert.DoesNotContain("my-master-password", request.Body);
                Assert.DoesNotContain(base64, WebUtility.UrlDecode(request.Body));
            });
        }

        #endregion

        #region ViewModel_AccountWithoutSupportedMethod_ExplainsIt

        /// <summary>
        ///     An account that only has a passkey gets an explanation instead of a code field.
        /// </summary>
        [Fact]
        public async Task ViewModel_AccountWithoutSupportedMethod_ExplainsIt()
        {
            _server.Answer(HttpStatusCode.OK, FakeServer.Prelogin).Answer(HttpStatusCode.BadRequest, """{"TwoFactorProviders2":{"7":{}}}""");
            using var viewModel = CreateViewModel();

            await viewModel.StartAsync("password"u8.ToArray());

            Assert.False(viewModel.IsTwoFactorStep);
            Assert.Contains("does not support", viewModel.Status);
        }

        #endregion

        #region ViewModel_EmailOnly_RequestsCodeOnce

        /// <summary>
        ///     If email is the only method, the code is requested without a click.
        /// </summary>
        [Fact]
        public async Task ViewModel_EmailOnly_RequestsCodeOnce()
        {
            _server.Answer(HttpStatusCode.OK, FakeServer.Prelogin).Answer(HttpStatusCode.BadRequest, """{"TwoFactorProviders2":{"1":{"Email":"us***@example.com"}}}""").Answer(HttpStatusCode.OK, "");
            using var viewModel = CreateViewModel();

            await viewModel.StartAsync("password"u8.ToArray());

            Assert.Single(_server.Requests, request => request.Path == "/api/two-factor/send-email-login");
            Assert.Contains("us***@example.com", viewModel.Status);
        }

        #endregion

        #region ViewModel_WithTwoFactor_StoresAccountAfterCode

        /// <summary>
        ///     The account is stored only after the right code. A wrong code can be corrected without the password, "remember this
        ///     device" is never requested, and all attempts use the same device id.
        /// </summary>
        [Fact]
        public async Task ViewModel_WithTwoFactor_StoresAccountAfterCode()
        {
            _server.Answer(HttpStatusCode.OK, FakeServer.Prelogin).Answer(HttpStatusCode.BadRequest, TwoFactor).Answer(HttpStatusCode.BadRequest, """{"message":"Invalid TOTP code!"}""").Answer(HttpStatusCode.OK, FakeServer.Tokens);
            using var viewModel = CreateViewModel();
            var completed = 0;
            viewModel.Completed += (_, _) => completed++;

            await viewModel.StartAsync("password"u8.ToArray());
            Assert.True(viewModel.IsTwoFactorStep);
            Assert.Equal([TwoFactorMethod.Authenticator, TwoFactorMethod.Email], viewModel.Methods.Select(method => method.Value));

            await viewModel.SubmitCodeAsync("000000");
            Assert.Null(_stored);
            Assert.Contains("wrong", viewModel.Status);

            await viewModel.SubmitCodeAsync("123 456");
            Assert.Equal(1, completed);
            Assert.True(CreateStore().TryLoad(out var accounts));
            var account = Assert.Single(accounts);
            Assert.Equal("vault.example.com", account.Name);
            Assert.Equal("refresh-secret", account.RefreshToken);

            var logins = _server.Requests.Where(request => request.Path == "/identity/connect/token").Select(request => request.Body).ToList();
            Assert.Contains("twoFactorToken=123456", logins[2]);
            Assert.All(logins, body => Assert.Contains($"deviceIdentifier={account.DeviceId}", body));
            Assert.All(logins, body => Assert.DoesNotContain("twoFactorRemember=1", body));
            Assert.All(_server.Requests, request => Assert.True(request.Request.Headers.Contains("Bitwarden-Client-Version")));
        }

        #endregion

        #endregion

        #region Private Methods

        #region CreateClient

        /// <summary>
        ///     Creates a client of the fake server.
        /// </summary>
        /// <returns>The client.</returns>
        private VaultwardenClient CreateClient() => new(new Uri("https://vault.example.com/"), _server);

        #endregion

        #region CreateStore

        /// <summary>
        ///     Creates a store on <see cref="_stored" />.
        /// </summary>
        /// <returns>The store.</returns>
        private AccountStore CreateStore() => new(() => _stored, value => _stored = value);

        #endregion

        #region CreateViewModel

        /// <summary>
        ///     Creates the view model of the sign-in window for the fake server.
        /// </summary>
        /// <returns>The view model.</returns>
        private SignInViewModel CreateViewModel() => new(CreateStore(), null, _ => CreateClient()) { Server = "vault.example.com", Email = "User@Example.com" };

        #endregion

        #region StartAsync

        /// <summary>
        ///     Starts a sign-in at the fake server.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <returns>The session.</returns>
        private Task<SignInSession> StartAsync(byte[] password) => SignInSession.StartAsync(CreateClient(), "user@example.com", password, Guid.NewGuid(), CancellationToken.None);

        #endregion

        #endregion
    }
}
