using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Integration
{
    /// <summary>
    ///     A synthetic account on the local test server. Its vault keys are real.
    /// </summary>
    public sealed class TestAccount : IDisposable
    {
        #region Public Properties

        /// <summary>
        ///     The random email address.
        /// </summary>
        public string Email { get; } = $"test-{Guid.NewGuid():N}@example.com";

        /// <summary>
        ///     The random password.
        /// </summary>
        public byte[] Password => Encoding.UTF8.GetBytes(_password);

        #endregion

        #region Private Fields

        /// <summary>
        ///     The keys of the user and the organization, and the encrypted items.
        /// </summary>
        private readonly VaultBuilder _builder = new();

        /// <summary>
        ///     The key pair of the user.
        /// </summary>
        private readonly RSA _rsa = RSA.Create(2048);

        /// <summary>
        ///     The HTTP client for the setup.
        /// </summary>
        private readonly HttpClient _http = new(ServerConnector.CreateHandler()) { BaseAddress = LiveFactAttribute.Server };

        /// <summary>
        ///     The id of the login that was added last.
        /// </summary>
        private string _lastItem = string.Empty;

        /// <summary>
        ///     The login hash.
        /// </summary>
        private string _loginHash = string.Empty;

        /// <summary>
        ///     The password text.
        /// </summary>
        private readonly string _password = $"Tëst {Guid.NewGuid():N}";

        /// <summary>
        ///     The authenticator secret.
        /// </summary>
        private byte[] _secret = [];

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Releases the HTTP client and the key pair.
        /// </summary>
        public void Dispose()
        {
            _http.Dispose();
            _rsa.Dispose();
        }

        #endregion

        #region Public Methods

        #region AddFileAsync

        /// <summary>
        ///     Attaches a file to the login that was added last.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <param name="content">The content.</param>
        public async Task AddFileAsync(string name, byte[] content)
        {
            var key = RandomNumberGenerator.GetBytes(64);
            var file = VaultBuilder.EncryptFile(content, key);
            var answer = await SendAsync(HttpMethod.Post, $"api/ciphers/{_lastItem}/attachment/v2", new { key = VaultBuilder.Encrypt(key, _builder.LastItemKey), fileName = VaultBuilder.Encrypt(Encoding.UTF8.GetBytes(name), _builder.LastItemKey), fileSize = file.Length });
            using var form = new MultipartFormDataContent { { new ByteArrayContent(file), "data", "file" } };
            using var response = await _http.PostAsync($"api/ciphers/{_lastItem}/attachment/{answer.GetProperty("attachmentId").GetString()}", form);
            Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
        }

        #endregion

        #region AddLoginAsync

        /// <summary>
        ///     Adds a login on the server.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <param name="password">The password.</param>
        public async Task AddLoginAsync(string name, string password)
        {
            _builder.AddLogin(name, "live-user", password);
            _lastItem = (await SendAsync(HttpMethod.Post, "api/ciphers", PrepareItem(null))).GetProperty("id").GetString()!;
        }

        #endregion

        #region AddOrganizationLoginAsync

        /// <summary>
        ///     Creates an organization with one login on the server.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <param name="password">The password.</param>
        public async Task AddOrganizationLoginAsync(string name, string password)
        {
            using var rsa = RSA.Create(2048);
            var organization = await SendAsync(HttpMethod.Post, "api/organizations", new
            {
                name = "Live organization",
                billingEmail = Email,
                planType = 0,
                collectionName = VaultBuilder.Encrypt("Default"u8.ToArray(), _builder.OrganizationKey),
                key = "4." + Convert.ToBase64String(_rsa.Encrypt(_builder.OrganizationKey, RSAEncryptionPadding.OaepSHA1)),
                keys = new { publicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()), encryptedPrivateKey = VaultBuilder.Encrypt(rsa.ExportPkcs8PrivateKey(), _builder.OrganizationKey) }
            });
            var sync = await _http.GetFromJsonAsync<JsonElement>("api/sync");
            _builder.AddLogin(name, "live-user", password, true);
            await SendAsync(HttpMethod.Post, "api/ciphers/create", new { cipher = PrepareItem(organization.GetProperty("id").GetString()), collectionIds = new[] { sync.GetProperty("collections")[0].GetProperty("id").GetString() } });
        }

        #endregion

        #region CreateAsync

        /// <summary>
        ///     Registers a new account.
        /// </summary>
        /// <param name="kdf">The derivation settings.</param>
        /// <returns>The account.</returns>
        public static async Task<TestAccount> CreateAsync(KdfSettings kdf)
        {
            var account = new TestAccount();
            var masterKey = MasterKey.Derive(account.Password, account.Email, kdf);
            account._loginHash = MasterKey.ComputeLoginHash(masterKey, account.Password);
            account._http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var token = (await account.SendAsync(HttpMethod.Post, "identity/accounts/register/send-verification-email", new { email = account.Email, name = "Test", receiveMarketingEmails = false })).GetString();
            await account.SendAsync(HttpMethod.Post, "identity/accounts/register/finish", new
            {
                email = account.Email,
                emailVerificationToken = token,
                masterPasswordHash = account._loginHash,
                userSymmetricKey = VaultBuilder.Encrypt(account._builder.UserKey, VaultBuilder.Stretch(masterKey)),
                userAsymmetricKeys = new { publicKey = Convert.ToBase64String(account._rsa.ExportSubjectPublicKeyInfo()), encryptedPrivateKey = VaultBuilder.Encrypt(account._rsa.ExportPkcs8PrivateKey(), account._builder.UserKey) },
                kdf = (int)kdf.Type,
                kdfIterations = kdf.Iterations,
                kdfMemory = kdf.MemoryMib,
                kdfParallelism = kdf.Parallelism
            });

            using var client = new VaultwardenClient(LiveFactAttribute.Server!);
            var login = Assert.IsType<LoginResult.Success>(await client.LoginAsync(account.Email, account._loginHash, Guid.NewGuid(), null, null, CancellationToken.None));
            account._http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Tokens.AccessToken);
            return account;
        }

        #endregion

        #region EnableAuthenticatorAsync

        /// <summary>
        ///     Turns on the authenticator app. The previous code is used, because the server accepts each code only once.
        /// </summary>
        public async Task EnableAuthenticatorAsync()
        {
            var answer = await SendAsync(HttpMethod.Post, "api/two-factor/get-authenticator", new { masterPasswordHash = _loginHash });
            var key = answer.GetProperty("authenticator").GetProperty("key").GetString()!;
            _secret = DecodeBase32(key);
            await SendAsync(HttpMethod.Put, "api/two-factor/authenticator", new { key, token = GetCode(-1), userVerificationToken = answer.GetProperty("userVerificationToken").GetString() });
        }

        #endregion

        #region EnableEmailAsync

        /// <summary>
        ///     Turns on email codes.
        /// </summary>
        public async Task EnableEmailAsync()
        {
            var answer = await SendAsync(HttpMethod.Post, "api/two-factor/get-email", new { masterPasswordHash = _loginHash });
            var verification = answer.GetProperty("userVerificationToken").GetString();
            await SendAsync(HttpMethod.Post, "api/two-factor/send-email", new { email = Email, userVerificationToken = verification });
            var code = await ReadEmailCodeAsync(null);
            await SendAsync(HttpMethod.Put, "api/two-factor/email", new { email = Email, token = code, userVerificationToken = verification });
        }

        #endregion

        #region GetCode

        /// <summary>
        ///     Computes an authenticator code (RFC 6238).
        /// </summary>
        /// <param name="offset">The time step relative to now.</param>
        /// <returns>The code.</returns>
        public string GetCode(int offset = 0)
        {
            var counter = BitConverter.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30 + offset);
            Array.Reverse(counter);
            var hash = HMACSHA1.HashData(_secret, counter);
            var start = hash[^1] & 15;
            var number = ((hash[start] & 127) << 24) | (hash[start + 1] << 16) | (hash[start + 2] << 8) | hash[start + 3];
            return (number % 1_000_000).ToString("D6");
        }

        #endregion

        #region ReadEmailCodeAsync

        /// <summary>
        ///     Waits for an email code.
        /// </summary>
        /// <param name="previous">The code of an earlier email to ignore, or null.</param>
        /// <returns>The code.</returns>
        public async Task<string> ReadEmailCodeAsync(string? previous)
        {
            using var mail = new HttpClient(ServerConnector.CreateHandler()) { BaseAddress = LiveFactAttribute.Mail };
            for (var attempt = 0; attempt < 50; attempt++)
            {
                var found = await mail.GetFromJsonAsync<JsonElement>($"api/v1/search?query={Uri.EscapeDataString($"to:{Email}")}");
                foreach (var message in found.GetProperty("messages").EnumerateArray())
                {
                    var text = (await mail.GetFromJsonAsync<JsonElement>($"api/v1/message/{message.GetProperty("ID").GetString()}")).GetProperty("Text").GetString()!;
                    var match = Regex.Match(text, @"(?<!\d)\d{6}(?!\d)");
                    if (match.Success && match.Value != previous) return match.Value;
                }

                await Task.Delay(200);
            }

            throw new TimeoutException("No email with a code arrived.");
        }

        #endregion

        #region RevokeSessionsAsync

        /// <summary>
        ///     Ends all sessions of the account, as "deauthorize sessions" in the web vault does.
        /// </summary>
        public Task RevokeSessionsAsync() => SendAsync(HttpMethod.Post, "api/accounts/security-stamp", new { masterPasswordHash = _loginHash });

        #endregion

        #endregion

        #region Private Methods

        #region DecodeBase32

        /// <summary>
        ///     Decodes Base32.
        /// </summary>
        /// <param name="text">The text.</param>
        /// <returns>The bytes.</returns>
        private static byte[] DecodeBase32(string text)
        {
            var bits = string.Concat(text.TrimEnd('=').Select(character => Convert.ToString("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(character), 2).PadLeft(5, '0')));
            return Enumerable.Range(0, bits.Length / 8).Select(index => Convert.ToByte(bits.Substring(index * 8, 8), 2)).ToArray();
        }

        #endregion

        #region PrepareItem

        /// <summary>
        ///     Prepares the last built item for the server.
        /// </summary>
        /// <param name="organizationId">The organization, or null.</param>
        /// <returns>The item.</returns>
        private JsonObject PrepareItem(string? organizationId)
        {
            var item = JsonSerializer.SerializeToNode(_builder.Items[^1])!.AsObject();
            item.Remove("id");
            item.Remove("attachments");
            item["organizationId"] = organizationId;
            return item;
        }

        #endregion

        #region SendAsync

        /// <summary>
        ///     Sends a setup request.
        /// </summary>
        /// <param name="method">The method.</param>
        /// <param name="path">The path.</param>
        /// <param name="body">The body.</param>
        /// <returns>The answer.</returns>
        private async Task<JsonElement> SendAsync(HttpMethod method, string path, object body)
        {
            using var request = new HttpRequestMessage(method, path) { Content = JsonContent.Create(body) };
            using var response = await _http.SendAsync(request);
            var text = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, $"{path}: {(int)response.StatusCode} {(response.IsSuccessStatusCode ? string.Empty : text)}");
            return string.IsNullOrWhiteSpace(text) ? default : JsonSerializer.Deserialize<JsonElement>(text);
        }

        #endregion

        #endregion
    }
}
