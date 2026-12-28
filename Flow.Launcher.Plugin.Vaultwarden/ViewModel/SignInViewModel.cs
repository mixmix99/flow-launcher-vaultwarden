using System.Security.Cryptography;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.SignIn;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;

namespace Flow.Launcher.Plugin.Vaultwarden.ViewModel
{
    /// <summary>
    ///     The sign-in window: address, email and password first, then the 2FA code if the account needs one.
    /// </summary>
    public sealed class SignInViewModel : BaseModel, IDisposable
    {
        #region Nested Records

        /// <summary>
        ///     A 2FA method with its display name.
        /// </summary>
        /// <param name="Value">The method.</param>
        /// <param name="Name">The display name.</param>
        public sealed record MethodOption(TwoFactorMethod Value, string Name);

        #endregion

        #region Public events

        /// <summary>
        ///     Raised when the sign-in succeeded and the account is stored.
        /// </summary>
        public event EventHandler? Completed;

        #endregion

        #region Public Properties

        /// <summary>
        ///     The email address.
        /// </summary>
        public string Email { get; set; } = string.Empty;

        /// <summary>
        ///     Whether the account is new, so address and email can be edited.
        /// </summary>
        public bool IsNewAccount => _existing is null;

        /// <summary>
        ///     Whether no request is running.
        /// </summary>
        public bool IsReady { get; private set; } = true;

        /// <summary>
        ///     Whether the code is asked for.
        /// </summary>
        public bool IsTwoFactorStep { get; private set; }

        /// <summary>
        ///     The supported 2FA methods of the account.
        /// </summary>
        public IReadOnlyList<MethodOption> Methods { get; private set; } = [];

        /// <summary>
        ///     The display name of the account.
        /// </summary>
        public string Name { get; set; } = string.Empty;

        /// <summary>
        ///     The chosen 2FA method.
        /// </summary>
        public TwoFactorMethod SelectedMethod { get; set; }

        /// <summary>
        ///     The server address.
        /// </summary>
        public string Server { get; set; } = string.Empty;

        /// <summary>
        ///     The message to the user.
        /// </summary>
        public string Status { get; private set; } = string.Empty;

        #endregion

        #region Private Fields

        /// <summary>
        ///     Cancels a running request when the window closes.
        /// </summary>
        private readonly CancellationTokenSource _cancellation = new();

        /// <summary>
        ///     The client of the entered server.
        /// </summary>
        private VaultwardenClient? _client;

        /// <summary>
        ///     Creates the client of a server.
        /// </summary>
        private readonly Func<Uri, VaultwardenClient> _createClient;

        /// <summary>
        ///     The id shown to the server. Kept for all attempts in this window, so they count as one device.
        /// </summary>
        private readonly Guid _deviceId;

        /// <summary>
        ///     The account to sign in again, or null for a new one.
        /// </summary>
        private readonly VaultAccount? _existing;

        /// <summary>
        ///     The running sign-in.
        /// </summary>
        private SignInSession? _session;

        /// <summary>
        ///     The account storage.
        /// </summary>
        private readonly AccountStore _store;

        /// <summary>
        ///     The parsed server address.
        /// </summary>
        private Uri? _serverAddress;

        /// <summary>
        ///     How often the vaults were locked when the current step started. A lock in the meantime keeps the new vault closed.
        /// </summary>
        private int _lockCount;

        /// <summary>
        ///     The vaults, to open the new one right away. Null leaves it locked.
        /// </summary>
        private readonly VaultService? _vaults;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the view model.
        /// </summary>
        /// <param name="store">The account storage.</param>
        /// <param name="existing">The account to sign in again, or null for a new one.</param>
        /// <param name="createClient">Creates the client of a server; null uses the real one.</param>
        /// <param name="vaults">The vaults, to open the new one right away; null leaves it locked.</param>
        public SignInViewModel(AccountStore store, VaultAccount? existing = null, Func<Uri, VaultwardenClient>? createClient = null, VaultService? vaults = null)
        {
            _vaults = vaults;
            _store = store;
            _existing = existing;
            _createClient = createClient ?? (server => new VaultwardenClient(server));
            _deviceId = existing?.DeviceId ?? Guid.NewGuid();
            if (existing is null) return;

            Name = existing.Name;
            Server = existing.Server.ToString();
            Email = existing.Email;
        }

        /// <summary>
        ///     Cancels a running request and releases the client.
        /// </summary>
        public void Dispose()
        {
            _cancellation.Cancel();
            _cancellation.Dispose();
            _client?.Dispose();
            _session?.Dispose();
            _session = null;
        }

        #endregion

        #region Public Methods

        #region SendEmailCodeAsync

        /// <summary>
        ///     Has a code sent by email.
        /// </summary>
        public Task SendEmailCodeAsync() => RunAsync("Sending the code…", async token =>
        {
            if (_session is not { } session) return;

            await session.SendEmailCodeAsync(token);
            var hint = (session.Result as LoginResult.TwoFactorRequired)?.EmailHint;
            Status = $"A code was sent to {hint ?? "your email address"}.";
        });

        #endregion

        #region StartAsync

        /// <summary>
        ///     Signs in with the master password.
        /// </summary>
        /// <param name="password">The password in UTF-8. It is cleared, whatever happens.</param>
        public async Task StartAsync(byte[] password)
        {
            if (!ServerAddress.TryParse(Server, out var server) || string.IsNullOrWhiteSpace(Email) || password.Length == 0)
            {
                CryptographicOperations.ZeroMemory(password);
                Status = server is null ? "Enter a server address that starts with https://." : "Enter your email address and master password.";
                RaiseChanged();
                return;
            }

            await RunAsync("Signing in…", async token =>
            {
                _client?.Dispose();
                _client = _createClient(server);
                _serverAddress = server;
                _session?.Dispose();
                _session = null;
                _lockCount = _vaults?.LockCount ?? 0;
                _session = await SignInSession.StartAsync(_client, Email, password, _deviceId, token);
                await HandleResultAsync(_session, token);
            });

            CryptographicOperations.ZeroMemory(password);
            if (IsTwoFactorStep && SelectedMethod == TwoFactorMethod.Email) await SendEmailCodeAsync();
        }

        #endregion

        #region SubmitCodeAsync

        /// <summary>
        ///     Finishes the sign-in with the 2FA code.
        /// </summary>
        /// <param name="code">The code.</param>
        public Task SubmitCodeAsync(string code)
        {
            if (string.IsNullOrWhiteSpace(code) || _session is not { } session) return Task.CompletedTask;

            return RunAsync("Checking the code…", async token =>
            {
                _lockCount = _vaults?.LockCount ?? 0;
                await session.SubmitCodeAsync(SelectedMethod, code, token);
                await HandleResultAsync(session, token);
            });
        }

        #endregion

        #endregion

        #region Private Methods

        #region HandleResultAsync

        /// <summary>
        ///     Stores the account, or shows the 2FA step.
        /// </summary>
        /// <param name="session">The sign-in.</param>
        /// <param name="token">The cancellation token.</param>
        private async Task HandleResultAsync(SignInSession session, CancellationToken token)
        {
            if (session.Result is LoginResult.Success success)
            {
                var email = Email.Trim().ToLowerInvariant();
                var account = new VaultAccount
                {
                    Id = _existing?.Id ?? Guid.NewGuid(),
                    DeviceId = _deviceId,
                    Name = string.IsNullOrWhiteSpace(Name) ? _serverAddress!.Host : Name.Trim(),
                    Server = _serverAddress!,
                    Email = email,
                    RefreshToken = success.Tokens.RefreshToken
                };
                _store.Save(account);
                await OpenVaultAsync(account, session, success.Tokens, token);
                Status = "Signed in.";
                Completed?.Invoke(this, EventArgs.Empty);
                return;
            }

            var methods = ((LoginResult.TwoFactorRequired)session.Result).Methods;
            if (methods is not { Count: > 0 })
            {
                Status = "This account only has 2FA methods the plugin does not support yet. Add an authenticator app or email codes in the web vault.";
                return;
            }

            Methods = methods.Select(method => new MethodOption(method, ToName(method))).ToList();
            SelectedMethod = methods[0];
            IsTwoFactorStep = true;
            Status = "Enter your 2FA code.";
        }

        #endregion

        #region OpenVaultAsync

        /// <summary>
        ///     Loads the vault. If that fails, the account stays signed in and the vault can be unlocked later.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="session">The sign-in.</param>
        /// <param name="tokens">The session tokens.</param>
        /// <param name="token">The cancellation token.</param>
        private async Task OpenVaultAsync(VaultAccount account, SignInSession session, SessionTokens tokens, CancellationToken token)
        {
            if (_vaults is null) return;

            Status = "Loading the vault…";
            RaiseChanged();
            try
            {
                await _vaults.OpenAfterSignInAsync(account, session.CopyMasterKey(), tokens, _lockCount, token);
            }
            catch (Exception exception) when (exception is not (OutOfMemoryException or OperationCanceledException))
            {
                // The account is stored. Unlocking it later shows the reason.
            }
        }

        #endregion

        #region RaiseChanged

        /// <summary>
        ///     Updates all bindings.
        /// </summary>
        private void RaiseChanged() => OnPropertyChanged(string.Empty);

        #endregion

        #region RunAsync

        /// <summary>
        ///     Runs a request, blocks the window meanwhile and shows failures.
        /// </summary>
        /// <param name="status">The message while it runs.</param>
        /// <param name="action">The request.</param>
        private async Task RunAsync(string status, Func<CancellationToken, Task> action)
        {
            if (!IsReady) return;

            IsReady = false;
            Status = status;
            RaiseChanged();
            try
            {
                await action(_cancellation.Token);
            }
            catch (VaultException exception)
            {
                Status = exception.ToUserText();
            }
            catch (InvalidOperationException)
            {
                Status = "The stored accounts cannot be read, so nothing was changed. Reset them in the plugin settings.";
            }
            catch (CryptographicException)
            {
                Status = "Windows could not encrypt the account, so nothing was stored.";
            }
            catch (OperationCanceledException)
            {
                // The window was closed.
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Status = "The server sent an unexpected answer.";
            }
            finally
            {
                IsReady = true;
                RaiseChanged();
            }
        }

        #endregion

        #region ToName

        /// <summary>
        ///     Returns the display name of a 2FA method.
        /// </summary>
        /// <param name="method">The method.</param>
        /// <returns>The name.</returns>
        private static string ToName(TwoFactorMethod method) => method switch
        {
            TwoFactorMethod.Authenticator => "Authenticator app",
            TwoFactorMethod.Email => "Email code",
            _ => "YubiKey"
        };

        #endregion

        #endregion
    }
}
