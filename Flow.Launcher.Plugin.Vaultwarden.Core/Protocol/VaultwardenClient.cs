using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     Talks to one Vaultwarden server. Requests and answers are never logged.
    /// </summary>
    public sealed class VaultwardenClient : IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The client id of the login. "desktop" is what a Windows program signs in as.
        /// </summary>
        private const string ClientId = "desktop";

        /// <summary>
        ///     The Bitwarden client version whose formats this plugin follows. The server requires it.
        /// </summary>
        private const string ClientVersion = "2026.11.0";

        /// <summary>
        ///     The device name shown in the account's device list.
        /// </summary>
        private const string DeviceName = "Flow Launcher";

        /// <summary>
        ///     The device type "Windows desktop".
        /// </summary>
        private const string DeviceType = "6";

        /// <summary>
        ///     The largest accepted answer of the endpoints used here.
        /// </summary>
        private const int MaxAnswerBytes = 1024 * 1024;

        /// <summary>
        ///     The largest accepted vault or file.
        /// </summary>
        private const int MaxVaultBytes = 256 * 1024 * 1024;

        /// <summary>
        ///     How long loading a vault or file may take.
        /// </summary>
        private static readonly TimeSpan VaultTimeout = TimeSpan.FromMinutes(5);

        #endregion

        #region Private Fields

        /// <summary>
        ///     The HTTP client.
        /// </summary>
        private readonly HttpClient _http;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates a client.
        /// </summary>
        /// <param name="server">The base address, see <see cref="ServerAddress" />.</param>
        public VaultwardenClient(Uri server) : this(server, ServerConnector.CreateHandler())
        {
        }

        /// <summary>
        ///     Creates a client with its own message handler, for tests.
        /// </summary>
        /// <param name="server">The base address.</param>
        /// <param name="handler">The handler, disposed with the client.</param>
        internal VaultwardenClient(Uri server, HttpMessageHandler handler)
        {
            _http = new HttpClient(handler) { BaseAddress = server, Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = MaxAnswerBytes };
            _http.DefaultRequestHeaders.Add("Bitwarden-Client-Name", ClientId);
            _http.DefaultRequestHeaders.Add("Bitwarden-Client-Version", ClientVersion);
            _http.DefaultRequestHeaders.Add("Device-Type", DeviceType);
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("flow-launcher-vaultwarden");
        }

        /// <summary>
        ///     Releases the HTTP client.
        /// </summary>
        public void Dispose() => _http.Dispose();

        #endregion

        #region Public Methods

        #region GetFileAsync

        /// <summary>
        ///     Loads a file of an item, still encrypted. The server first gives an address that is valid for a short time.
        /// </summary>
        /// <param name="accessToken">The access token.</param>
        /// <param name="itemId">The id of the item.</param>
        /// <param name="fileId">The id of the file.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The encrypted file.</returns>
        public async Task<byte[]> GetFileAsync(string accessToken, string itemId, string fileId, CancellationToken token)
        {
            var (item, file) = (Uri.EscapeDataString(itemId), Uri.EscapeDataString(fileId));
            var answer = await GetAsync($"api/ciphers/{item}/attachment/{file}", accessToken, MaxAnswerBytes, token);
            string? text;
            try
            {
                using var json = JsonDocument.Parse(answer);
                text = GetText(json.RootElement, "url");
            }
            catch (JsonException)
            {
                throw new VaultException(VaultError.UnexpectedAnswer);
            }

            if (!Uri.TryCreate(text, UriKind.Absolute, out var address)) throw new VaultException(VaultError.UnexpectedAnswer);

            // The server may know itself under another name. Its own files are always loaded from the address the user signed in to.
            var path = $"attachments/{item}/{file}";
            if (address.AbsolutePath.EndsWith("/" + path, StringComparison.Ordinal)) return await GetAsync(path + address.Query, null, MaxVaultBytes, token);

            // Otherwise the file is in an object storage. The access token is never sent there.
            return address.Scheme == Uri.UriSchemeHttps ? await GetAsync(address.AbsoluteUri, null, MaxVaultBytes, token) : throw new VaultException(VaultError.UnexpectedAnswer);
        }

        #endregion

        #region GetKdfSettingsAsync

        /// <summary>
        ///     Asks how the master key of an account is derived.
        /// </summary>
        /// <param name="email">The email address.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The settings, already checked to be acceptable.</returns>
        public async Task<KdfSettings> GetKdfSettingsAsync(string email, CancellationToken token)
        {
            using var response = await SendAsync("identity/accounts/prelogin", JsonContent.Create(new { email }), token);
            if (!response.IsSuccessStatusCode) throw Failure(response, VaultError.UnexpectedAnswer);

            using var json = await ReadJsonAsync(response, token);
            var root = json.RootElement;
            if (GetInt(root, "kdf") is not { } type || GetInt(root, "kdfIterations") is not { } iterations) throw new VaultException(VaultError.UnexpectedAnswer);

            var settings = new KdfSettings((KdfType)type, iterations, GetInt(root, "kdfMemory"), GetInt(root, "kdfParallelism"));
            return settings.IsAcceptable() ? settings : throw new VaultException(VaultError.UnexpectedAnswer);
        }

        #endregion

        #region GetRevisionAsync

        /// <summary>
        ///     Asks when the vault changed last.
        /// </summary>
        /// <param name="accessToken">The access token.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The time in milliseconds.</returns>
        public async Task<long> GetRevisionAsync(string accessToken, CancellationToken token)
        {
            var answer = await GetAsync("api/accounts/revision-date", accessToken, 100, token);
            return long.TryParse(Encoding.UTF8.GetString(answer), out var revision) ? revision : throw new VaultException(VaultError.UnexpectedAnswer);
        }

        #endregion

        #region GetVaultAsync

        /// <summary>
        ///     Loads the complete vault, still encrypted.
        /// </summary>
        /// <param name="accessToken">The access token.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The answer.</returns>
        public Task<byte[]> GetVaultAsync(string accessToken, CancellationToken token) => GetAsync("api/sync?excludeDomains=true", accessToken, MaxVaultBytes, token);

        #endregion

        #region LoginAsync

        /// <summary>
        ///     Signs in with the login hash and, if given, a 2FA code. "Remember this device" is never requested.
        /// </summary>
        /// <param name="email">The email address.</param>
        /// <param name="loginHash">The login hash.</param>
        /// <param name="deviceId">The stable id of this installation for the account.</param>
        /// <param name="method">The 2FA method, or null for the first attempt.</param>
        /// <param name="code">The 2FA code, or null.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The tokens, or the 2FA methods to choose from.</returns>
        public async Task<LoginResult> LoginAsync(string email, string loginHash, Guid deviceId, TwoFactorMethod? method, string? code, CancellationToken token)
        {
            var fields = new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = ClientId,
                ["scope"] = "api offline_access",
                ["username"] = email,
                ["password"] = loginHash,
                ["deviceType"] = DeviceType,
                ["deviceIdentifier"] = deviceId.ToString(),
                ["deviceName"] = DeviceName
            };

            if (method is not null)
            {
                fields["twoFactorProvider"] = ((int)method).ToString();
                fields["twoFactorToken"] = code ?? string.Empty;
                fields["twoFactorRemember"] = "0";
            }

            using var response = await SendAsync("identity/connect/token", new FormUrlEncodedContent(fields), token);
            if (response.IsSuccessStatusCode) return new LoginResult.Success(await ReadTokensAsync(response, token));
            if (response.StatusCode != HttpStatusCode.BadRequest) throw Failure(response, VaultError.UnexpectedAnswer);

            using var json = await ReadJsonAsync(response, token);
            var root = json.RootElement;
            if (method is null && root.TryGetProperty("TwoFactorProviders2", out var providers) && providers.ValueKind == JsonValueKind.Object) return ReadTwoFactor(providers);
            if (GetText(root, "error") is "invalid_client_version" or "version_header_missing") throw new VaultException(VaultError.ClientOutdated);

            if (method is not null) throw new VaultException(VaultError.WrongCode);

            var message = GetText(root, "message") ?? string.Empty;
            throw new VaultException(message.Contains("password is incorrect", StringComparison.OrdinalIgnoreCase) ? VaultError.WrongCredentials : VaultError.Refused);
        }

        #endregion

        #region RefreshAsync

        /// <summary>
        ///     Gets a new access token. No password and no 2FA code is needed while the session lasts.
        /// </summary>
        /// <param name="refreshToken">The stored refresh token.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The new tokens.</returns>
        public async Task<SessionTokens> RefreshAsync(string refreshToken, CancellationToken token)
        {
            var fields = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["client_id"] = ClientId, ["refresh_token"] = refreshToken };
            using var response = await SendAsync("identity/connect/token", new FormUrlEncodedContent(fields), token);
            if (response.IsSuccessStatusCode) return await ReadTokensAsync(response, token);

            if (response.StatusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)) throw Failure(response, VaultError.UnexpectedAnswer);

            // Only an answer that Vaultwarden itself sends ends the session, because that deletes the cached vault.
            using var json = await ReadJsonAsync(response, token);
            throw new VaultException(GetText(json.RootElement, "error") switch
            {
                "invalid_grant" => VaultError.SessionEnded,
                "invalid_client_version" or "version_header_missing" => VaultError.ClientOutdated,
                _ => VaultError.UnexpectedAnswer
            });
        }

        #endregion

        #region SendEmailCodeAsync

        /// <summary>
        ///     Asks the server to send a 2FA code by email.
        /// </summary>
        /// <param name="email">The email address of the account.</param>
        /// <param name="loginHash">The login hash.</param>
        /// <param name="deviceId">The id of this installation for the account.</param>
        /// <param name="token">The cancellation token.</param>
        public async Task SendEmailCodeAsync(string email, string loginHash, Guid deviceId, CancellationToken token)
        {
            var content = JsonContent.Create(new { email, masterPasswordHash = loginHash, deviceIdentifier = deviceId });
            using var response = await SendAsync("api/two-factor/send-email-login", content, token);
            if (!response.IsSuccessStatusCode) throw Failure(response, VaultError.UnexpectedAnswer);
        }

        #endregion

        #endregion

        #region Private Methods

        #region Failure

        /// <summary>
        ///     Creates the exception for a failed answer.
        /// </summary>
        /// <param name="response">The answer.</param>
        /// <param name="fallback">The reason if the status says nothing specific.</param>
        /// <returns>The exception.</returns>
        private static VaultException Failure(HttpResponseMessage response, VaultError fallback) => new(response.StatusCode switch
        {
            HttpStatusCode.TooManyRequests => VaultError.RateLimited,
            HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout => VaultError.Unreachable,
            _ => fallback
        });

        #endregion

        #region GetAsync

        /// <summary>
        ///     Loads an answer.
        /// </summary>
        /// <param name="path">The path below the server address, or a complete address.</param>
        /// <param name="accessToken">The access token, or null to send none.</param>
        /// <param name="maxBytes">The largest accepted size.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The answer.</returns>
        private async Task<byte[]> GetAsync(string path, string? accessToken, int maxBytes, CancellationToken token)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(VaultTimeout);
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, path);
                if (accessToken is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
                if (!response.IsSuccessStatusCode) throw Failure(response, VaultError.UnexpectedAnswer);

                await using var stream = await response.Content.ReadAsStreamAsync(limit.Token);
                using var content = new MemoryStream();
                var buffer = new byte[81920];
                int count;
                while ((count = await stream.ReadAsync(buffer, limit.Token)) > 0)
                {
                    if (content.Length + count > maxBytes) throw new VaultException(VaultError.UnexpectedAnswer);
                    content.Write(buffer, 0, count);
                }

                return content.ToArray();
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException || (exception is OperationCanceledException && !token.IsCancellationRequested))
            {
                throw new VaultException(VaultError.Unreachable, exception);
            }
            catch (FormatException)
            {
                // The access token cannot be sent. The message would quote it.
                throw new VaultException(VaultError.UnexpectedAnswer);
            }
        }

        #endregion

        #region GetInt

        /// <summary>
        ///     Reads a whole number.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property name.</param>
        /// <returns>The number, or null.</returns>
        private static int? GetInt(JsonElement element, string name) =>
            element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;

        #endregion

        #region GetText

        /// <summary>
        ///     Reads a text.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property name.</param>
        /// <returns>The text, or null.</returns>
        private static string? GetText(JsonElement element, string name) =>
            element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        #endregion

        #region ReadJsonAsync

        /// <summary>
        ///     Reads the answer as a JSON object.
        /// </summary>
        /// <param name="response">The answer.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The document.</returns>
        private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken token)
        {
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
            }
            catch (JsonException)
            {
                // The parser's message can quote the answer, so it is not passed on.
                throw new VaultException(VaultError.UnexpectedAnswer);
            }

            if (document.RootElement.ValueKind == JsonValueKind.Object) return document;

            document.Dispose();
            throw new VaultException(VaultError.UnexpectedAnswer);
        }

        #endregion

        #region ReadTokensAsync

        /// <summary>
        ///     Reads the tokens of a successful login or refresh.
        /// </summary>
        /// <param name="response">The answer.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The tokens.</returns>
        private static async Task<SessionTokens> ReadTokensAsync(HttpResponseMessage response, CancellationToken token)
        {
            using var json = await ReadJsonAsync(response, token);
            var root = json.RootElement;
            if (GetText(root, "access_token") is not { Length: > 0 } access || GetText(root, "refresh_token") is not { Length: > 0 } refresh || GetInt(root, "expires_in") is not { } seconds)
                throw new VaultException(VaultError.UnexpectedAnswer);

            return new SessionTokens(access, refresh, DateTimeOffset.UtcNow.AddSeconds(seconds));
        }

        #endregion

        #region ReadTwoFactor

        /// <summary>
        ///     Reads the 2FA methods of an account.
        /// </summary>
        /// <param name="providers">The methods offered by the server, by number.</param>
        /// <returns>The supported methods.</returns>
        private static LoginResult.TwoFactorRequired ReadTwoFactor(JsonElement providers)
        {
            var methods = Enum.GetValues<TwoFactorMethod>().Where(method => providers.TryGetProperty(((int)method).ToString(), out _)).ToList();
            var emailHint = providers.TryGetProperty(((int)TwoFactorMethod.Email).ToString(), out var email) ? GetText(email, "Email") : null;
            return new LoginResult.TwoFactorRequired(methods, emailHint);
        }

        #endregion

        #region SendAsync

        /// <summary>
        ///     Sends a request and turns connection problems into <see cref="VaultException" />.
        /// </summary>
        /// <param name="path">The path below the server address.</param>
        /// <param name="content">The body.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The answer.</returns>
        private async Task<HttpResponseMessage> SendAsync(string path, HttpContent content, CancellationToken token)
        {
            try
            {
                return await _http.PostAsync(path, content, token);
            }
            catch (HttpRequestException exception)
            {
                throw new VaultException(VaultError.Unreachable, exception);
            }
            catch (TaskCanceledException exception) when (!token.IsCancellationRequested)
            {
                throw new VaultException(VaultError.Unreachable, exception);
            }
        }

        #endregion

        #endregion
    }
}
