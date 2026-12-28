using System.Security.Cryptography;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.SignIn
{
    /// <summary>
    ///     One sign-in: password first, then a 2FA code if the account needs one. It keeps the login hash, not the password, so a
    ///     code can be entered without typing the password again.
    /// </summary>
    public sealed class SignInSession : IDisposable
    {
        #region Public Properties

        /// <summary>
        ///     The last answer of the server.
        /// </summary>
        public LoginResult Result { get; private set; }

        #endregion

        #region Private Fields

        /// <summary>
        ///     The master key, kept until the vault is opened after the sign-in.
        /// </summary>
        private readonly byte[] _masterKey;

        /// <summary>
        ///     The client of the server.
        /// </summary>
        private readonly VaultwardenClient _client;

        /// <summary>
        ///     The id of this installation for the account.
        /// </summary>
        private readonly Guid _deviceId;

        /// <summary>
        ///     The email address.
        /// </summary>
        private readonly string _email;

        /// <summary>
        ///     The login hash.
        /// </summary>
        private readonly string _loginHash;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the session after the first answer.
        /// </summary>
        /// <param name="client">The client.</param>
        /// <param name="email">The email address.</param>
        /// <param name="loginHash">The login hash.</param>
        /// <param name="masterKey">The master key, owned by this object.</param>
        /// <param name="deviceId">The device id.</param>
        /// <param name="result">The first answer.</param>
        private SignInSession(VaultwardenClient client, string email, string loginHash, byte[] masterKey, Guid deviceId, LoginResult result)
        {
            _masterKey = masterKey;
            _client = client;
            _email = email;
            _loginHash = loginHash;
            _deviceId = deviceId;
            Result = result;
        }

        /// <summary>
        ///     Clears the master key.
        /// </summary>
        public void Dispose() => CryptographicOperations.ZeroMemory(_masterKey);

        #endregion

        #region Public Methods

        #region CopyMasterKey

        /// <summary>
        ///     Copies the master key, to open the vault after the sign-in.
        /// </summary>
        /// <returns>The copy. The caller clears it.</returns>
        public byte[] CopyMasterKey() => [.. _masterKey];

        #endregion

        #region SendEmailCodeAsync

        /// <summary>
        ///     Has a code sent by email.
        /// </summary>
        /// <param name="token">The cancellation token.</param>
        public Task SendEmailCodeAsync(CancellationToken token) => _client.SendEmailCodeAsync(_email, _loginHash, _deviceId, token);

        #endregion

        #region StartAsync

        /// <summary>
        ///     Starts a sign-in with the master password. The password buffer is cleared, whatever happens.
        /// </summary>
        /// <param name="client">The client of the server.</param>
        /// <param name="email">The email address.</param>
        /// <param name="password">The master password in UTF-8.</param>
        /// <param name="deviceId">The id of this installation for the account.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The session, with the answer in <see cref="Result" />.</returns>
        public static async Task<SignInSession> StartAsync(VaultwardenClient client, string email, byte[] password, Guid deviceId, CancellationToken token)
        {
            byte[]? masterKey = null;
            try
            {
                var address = email.Trim().ToLowerInvariant();
                var kdf = await client.GetKdfSettingsAsync(address, token);
                masterKey = await Task.Run(() => MasterKey.Derive(password, address, kdf), token);
                var loginHash = MasterKey.ComputeLoginHash(masterKey, password);
                var result = await client.LoginAsync(address, loginHash, deviceId, null, null, token);
                return new SignInSession(client, address, loginHash, masterKey, deviceId, result);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(masterKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
            }
        }

        #endregion

        #region SubmitCodeAsync

        /// <summary>
        ///     Finishes the sign-in with a 2FA code.
        /// </summary>
        /// <param name="method">The method the code belongs to.</param>
        /// <param name="code">The code. Spaces are ignored.</param>
        /// <param name="token">The cancellation token.</param>
        public async Task SubmitCodeAsync(TwoFactorMethod method, string code, CancellationToken token) =>
            Result = await _client.LoginAsync(_email, _loginHash, _deviceId, method, code.Replace(" ", string.Empty), token);

        #endregion

        #endregion
    }
}
