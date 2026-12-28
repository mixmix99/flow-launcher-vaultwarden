using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Integration
{
    /// <summary>
    ///     A synthetic account on the local test server. Its vault keys are placeholders, because these tests only sign in.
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
        ///     The HTTP client for the setup.
        /// </summary>
        private readonly HttpClient _http = new(ServerConnector.CreateHandler()) { BaseAddress = LiveFactAttribute.Server };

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
        ///     Releases the HTTP client.
        /// </summary>
        public void Dispose() => _http.Dispose();

        #endregion

        #region Public Methods

        #region CreateAsync

        /// <summary>
        ///     Registers a new account.
        /// </summary>
        /// <param name="kdf">The derivation settings.</param>
        /// <returns>The account.</returns>
        public static async Task<TestAccount> CreateAsync(KdfSettings kdf)
        {
            var account = new TestAccount();
            account._loginHash = MasterKey.ComputeLoginHash(MasterKey.Derive(account.Password, account.Email, kdf), account.Password);
            account._http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var token = (await account.SendAsync(HttpMethod.Post, "identity/accounts/register/send-verification-email", new { email = account.Email, name = "Test", receiveMarketingEmails = false })).GetString();
            var placeholder = $"2.{Convert.ToBase64String(new byte[16])}|{Convert.ToBase64String(new byte[80])}|{Convert.ToBase64String(new byte[32])}";
            using var rsa = RSA.Create(2048);
            await account.SendAsync(HttpMethod.Post, "identity/accounts/register/finish", new
            {
                email = account.Email,
                emailVerificationToken = token,
                masterPasswordHash = account._loginHash,
                userSymmetricKey = placeholder,
                userAsymmetricKeys = new { publicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()), encryptedPrivateKey = placeholder },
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
