using System.Collections.Concurrent;
using System.Security.Cryptography;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     Unlocks, locks and synchronizes the vaults of all accounts.
    /// </summary>
    public sealed class VaultService : IDisposable
    {
        #region Public events

        /// <summary>
        ///     Raised when a vault was unlocked, locked or synchronized. Can come from any thread.
        /// </summary>
        public event EventHandler? Changed;

        #endregion

        #region Public Properties

        /// <summary>
        ///     How often everything was locked.
        /// </summary>
        public int LockCount => _lockCount;

        #endregion

        #region Private Fields

        /// <summary>
        ///     The encrypted files.
        /// </summary>
        private readonly VaultCache _cache;

        /// <summary>
        ///     Creates the client of a server.
        /// </summary>
        private readonly Func<Uri, VaultwardenClient> _createClient;

        /// <summary>
        ///     Counts how often each account was removed or signed out, for the same reason as <see cref="_lockCount" />.
        /// </summary>
        private readonly Dictionary<Guid, int> _forgetCounts = [];

        /// <summary>
        ///     Lets only one unlock or synchronization run at a time for each account. A server that does not answer must not block the
        ///     other accounts.
        /// </summary>
        private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _gates = [];

        /// <summary>
        ///     Whether the keys of open vaults are stored, so they open again after a restart.
        /// </summary>
        private bool _keepsKeys;

        /// <summary>
        ///     Counts how often everything was locked, so a synchronization that is still running cannot unlock again.
        /// </summary>
        private int _lockCount;

        /// <summary>
        ///     Protects <see cref="_vaults" />.
        /// </summary>
        private readonly Lock _lock = new();

        /// <summary>
        ///     The accounts.
        /// </summary>
        private readonly AccountStore _store;

        /// <summary>
        ///     The unlocked vaults with a copy of their user key, by account.
        /// </summary>
        private readonly Dictionary<Guid, (OpenVault Vault, SymmetricKey UserKey)> _vaults = [];

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the service.
        /// </summary>
        /// <param name="store">The accounts.</param>
        /// <param name="cacheFolder">The folder of the encrypted files.</param>
        /// <param name="createClient">Creates the client of a server; null uses the real one.</param>
        public VaultService(AccountStore store, string cacheFolder, Func<Uri, VaultwardenClient>? createClient = null)
        {
            _store = store;
            _cache = new VaultCache(cacheFolder);
            _createClient = createClient ?? (server => new VaultwardenClient(server));
        }

        /// <summary>
        ///     Locks all vaults. Stored keys stay, so the vaults can open again at the next start.
        /// </summary>
        public void Dispose() => Lock();

        #endregion

        #region Public Methods

        #region CheckPasswordAsync

        /// <summary>
        ///     Checks the master password again, for items that require it. The password buffer is cleared.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="password">The master password in UTF-8.</param>
        /// <returns>True if it is right.</returns>
        public async Task<bool> CheckPasswordAsync(VaultAccount account, byte[] password)
        {
            byte[]? masterKey = null;
            try
            {
                if (_cache.ReadHeader(account) is not { } header) return false;

                masterKey = await DeriveAsync(header, password, CancellationToken.None);
                using var userKey = TryUnwrapUserKey(header, masterKey);
                return userKey is not null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }

        #endregion

        #region Find

        /// <summary>
        ///     Returns the unlocked vault of an account.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <returns>The vault, or null if it is locked.</returns>
        public OpenVault? Find(Guid accountId)
        {
            lock (_lock) return _vaults.TryGetValue(accountId, out var entry) ? entry.Vault : null;
        }

        #endregion

        #region LoadFileAsync

        /// <summary>
        ///     Loads and decrypts a file. It is only kept in memory.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="item">The item.</param>
        /// <param name="file">The file.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The content. The caller clears it.</returns>
        /// <exception cref="VaultException">The file cannot be loaded.</exception>
        /// <exception cref="ObjectDisposedException">The vault was locked in the meantime.</exception>
        public async Task<byte[]> LoadFileAsync(VaultAccount account, VaultItem item, VaultFile file, CancellationToken token)
        {
            using var client = _createClient(account.Server);
            var gate = GetGate(account);
            SessionTokens tokens;
            await gate.WaitAsync(token);
            try
            {
                tokens = await RefreshAsync(client, account, token);
            }
            finally
            {
                gate.Release();
            }

            var data = await client.GetFileAsync(tokens.AccessToken, item.Id, file.Id, token);
            return Find(account.Id) is { } vault ? vault.DecryptFile(item, file, data) : throw new ObjectDisposedException(nameof(OpenVault));
        }

        #endregion

        #region Lock

        /// <summary>
        ///     Locks all vaults and clears their keys from memory.
        /// </summary>
        public void Lock()
        {
            lock (_lock)
            {
                _lockCount++;
                foreach (var entry in _vaults.Values) Close(entry);
                _vaults.Clear();
            }

            Changed?.Invoke(this, EventArgs.Empty);
        }

        #endregion

        #region LockAndForgetKeys

        /// <summary>
        ///     Locks all vaults because the user wants it. Their stored keys are deleted, so they also stay locked after a restart.
        /// </summary>
        /// <exception cref="IOException">The vaults are locked, but a stored key could not be deleted.</exception>
        public void LockAndForgetKeys()
        {
            Lock();
            lock (_lock) _cache.DeleteKeys();
        }

        #endregion

        #region OpenAfterSignInAsync

        /// <summary>
        ///     Loads and unlocks the vault right after a sign-in, so the password is not needed twice. The master key is cleared.
        /// </summary>
        /// <param name="account">The account, already stored.</param>
        /// <param name="masterKey">The master key.</param>
        /// <param name="tokens">The session tokens.</param>
        /// <param name="lockCount">The value of <see cref="LockCount" /> when the sign-in started.</param>
        /// <param name="token">The cancellation token.</param>
        public async Task OpenAfterSignInAsync(VaultAccount account, byte[] masterKey, SessionTokens tokens, int lockCount, CancellationToken token)
        {
            var version = (lockCount, GetVersion(account).ForgetCount);
            var gate = GetGate(account);
            var hasGate = false;
            try
            {
                await gate.WaitAsync(token);
                hasGate = true;
                using var client = _createClient(account.Server);
                var (header, content) = await DownloadAsync(client, account, tokens, token);
                Open(account, header, content, TryUnwrapUserKey(header, masterKey) ?? throw new VaultException(VaultError.UnexpectedAnswer), version, true, token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
                if (hasGate) gate.Release();
            }
        }

        #endregion

        #region OpenWithStoredKeys

        /// <summary>
        ///     Opens the vaults whose keys were stored. Needs no server. Vaults that cannot be opened stay locked.
        /// </summary>
        public void OpenWithStoredKeys()
        {
            if (!_keepsKeys || !_store.TryLoad(out var accounts)) return;

            foreach (var account in accounts)
            {
                var version = GetVersion(account);
                if (_cache.ReadKey(account.Id) is not { } userKey) continue;

                if (_cache.ReadHeader(account) is not { } header || _cache.ReadContent(account, userKey) is not { } content)
                {
                    userKey.Dispose();
                    continue;
                }

                try
                {
                    Open(account, header, content, userKey, version, false, CancellationToken.None);
                }
                catch (VaultException)
                {
                    // The master password is asked for instead.
                }
            }
        }

        #endregion

        #region Remove

        /// <summary>
        ///     Removes an account with its cached vault.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <exception cref="IOException">The account is removed, but its encrypted file could not be deleted.</exception>
        public void Remove(Guid accountId)
        {
            _store.Remove(accountId);
            try
            {
                Forget(accountId);
            }
            finally
            {
                Changed?.Invoke(this, EventArgs.Empty);
            }
        }

        #endregion

        #region Reset

        /// <summary>
        ///     Forgets all accounts and cached vaults.
        /// </summary>
        public void Reset()
        {
            Lock();
            _store.Reset();
            _cache.DeleteAll();
        }

        #endregion

        #region SetKeepsKeys

        /// <summary>
        ///     Sets whether vaults open again after a restart. Stores the keys of the open vaults, or deletes all stored keys.
        /// </summary>
        /// <param name="value">Whether to store the keys.</param>
        /// <exception cref="IOException">A stored key could not be deleted.</exception>
        public void SetKeepsKeys(bool value)
        {
            lock (_lock)
            {
                _keepsKeys = value;
                if (!value) _cache.DeleteKeys();
                else
                    foreach (var (accountId, entry) in _vaults) StoreKey(accountId, entry.UserKey);
            }
        }

        #endregion

        #region SyncAsync

        /// <summary>
        ///     Loads the vault again if it changed on the server. Does nothing if it is locked.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="token">The cancellation token.</param>
        /// <exception cref="VaultException">The server cannot be reached, or the session has ended.</exception>
        public async Task SyncAsync(VaultAccount account, CancellationToken token)
        {
            var version = GetVersion(account);
            var gate = GetGate(account);
            await gate.WaitAsync(token);
            try
            {
                if (Find(account.Id) is null) return;

                using var client = _createClient(account.Server);
                var tokens = await RefreshAsync(client, account, token);
                var cached = _cache.ReadHeader(account);
                if (cached is not null && cached.Revision == await client.GetRevisionAsync(tokens.AccessToken, token)) return;

                var (header, content) = await DownloadAsync(client, account, tokens, token);
                SymmetricKey userKey;
                lock (_lock)
                {
                    if (!_vaults.TryGetValue(account.Id, out var entry)) return;
                    userKey = entry.UserKey.Copy();
                }

                if (cached?.WrappedUserKey != header.WrappedUserKey && !OpenVault.IsKeyOf(content, userKey))
                {
                    // The account got a new user key without ending the session. Only the master password opens it.
                    userKey.Dispose();
                    Forget(account.Id);
                    Changed?.Invoke(this, EventArgs.Empty);
                    return;
                }

                Open(account, header, content, userKey, version, true, token);
            }
            finally
            {
                gate.Release();
            }
        }

        #endregion

        #region UnlockAsync

        /// <summary>
        ///     Unlocks a vault with the master password: from the encrypted file if possible, otherwise from the server. The server is
        ///     also asked if the password does not fit the file, because it may have been changed on another device. The password
        ///     buffer is cleared.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="password">The master password in UTF-8.</param>
        /// <param name="token">The cancellation token.</param>
        /// <exception cref="VaultException">The password is wrong, or the vault cannot be loaded.</exception>
        public async Task UnlockAsync(VaultAccount account, byte[] password, CancellationToken token)
        {
            var version = GetVersion(account);
            var gate = GetGate(account);
            var hasGate = false;
            byte[]? masterKey = null;
            try
            {
                // This part does not wait for a synchronization, which may hang on a server that does not answer.
                var isWrongForFile = false;
                if (_cache.ReadHeader(account) is { } cached)
                {
                    masterKey = await DeriveAsync(cached, password, token);
                    var userKey = TryUnwrapUserKey(cached, masterKey);
                    if (userKey is not null && _cache.ReadContent(account, userKey) is { } cachedContent)
                    {
                        Open(account, cached, cachedContent, userKey, version, false, token);
                        return;
                    }

                    isWrongForFile = userKey is null;
                    userKey?.Dispose();
                }

                await gate.WaitAsync(token);
                hasGate = true;

                // A changed or damaged file is never partly used.
                if (!isWrongForFile) _cache.Delete(account.Id);
                using var client = _createClient(account.Server);
                var (header, content) = await DownloadForUnlockAsync(client, account, isWrongForFile, token);
                CryptographicOperations.ZeroMemory(masterKey);
                masterKey = await DeriveAsync(header, password, token);
                Open(account, header, content, TryUnwrapUserKey(header, masterKey) ?? throw new VaultException(VaultError.WrongPassword), version, true, token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
                CryptographicOperations.ZeroMemory(masterKey);
                if (hasGate) gate.Release();
            }
        }

        #endregion

        #endregion

        #region Private Methods

        #region Close

        /// <summary>
        ///     Clears the keys of a vault.
        /// </summary>
        /// <param name="entry">The vault.</param>
        private static void Close((OpenVault Vault, SymmetricKey UserKey) entry)
        {
            entry.Vault.Dispose();
            entry.UserKey.Dispose();
        }

        #endregion

        #region DeriveAsync

        /// <summary>
        ///     Derives the master key without blocking the caller.
        /// </summary>
        /// <param name="header">The derivation settings.</param>
        /// <param name="password">The master password in UTF-8.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The master key.</returns>
        private static async Task<byte[]> DeriveAsync(CacheHeader header, byte[] password, CancellationToken token)
        {
            if (!header.Kdf.IsAcceptable()) throw new VaultException(VaultError.UnexpectedAnswer);
            return await Task.Run(() => MasterKey.Derive(password, header.Salt, header.Kdf), token);
        }

        #endregion

        #region DownloadAsync

        /// <summary>
        ///     Loads the vault from the server.
        /// </summary>
        /// <param name="client">The client.</param>
        /// <param name="account">The account.</param>
        /// <param name="tokens">The session tokens.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The header and the content.</returns>
        private static async Task<(CacheHeader Header, byte[] Content)> DownloadAsync(VaultwardenClient client, VaultAccount account, SessionTokens tokens, CancellationToken token)
        {
            // The revision is read first: a change in between then only causes one more download.
            var revision = await client.GetRevisionAsync(tokens.AccessToken, token);
            var content = await client.GetVaultAsync(tokens.AccessToken, token);
            return (CacheHeader.FromSync(content, account.Id, account.Server, revision), content);
        }

        #endregion

        #region DownloadForUnlockAsync

        /// <summary>
        ///     Loads the vault from the server to unlock it.
        /// </summary>
        /// <param name="client">The client.</param>
        /// <param name="account">The account.</param>
        /// <param name="isWrongForFile">Whether the password did not fit the cached file.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The header and the content.</returns>
        private async Task<(CacheHeader Header, byte[] Content)> DownloadForUnlockAsync(VaultwardenClient client, VaultAccount account, bool isWrongForFile, CancellationToken token)
        {
            try
            {
                return await DownloadAsync(client, account, await RefreshAsync(client, account, token), token);
            }
            catch (VaultException exception) when (isWrongForFile && exception.Error != VaultError.SessionEnded)
            {
                // Without the server, the file is all there is to compare with.
                throw new VaultException(VaultError.WrongPassword);
            }
        }

        #endregion

        #region Forget

        /// <summary>
        ///     Locks a vault and deletes its file.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        private void Forget(Guid accountId)
        {
            lock (_lock)
            {
                _forgetCounts[accountId] = _forgetCounts.GetValueOrDefault(accountId) + 1;
                if (_vaults.Remove(accountId, out var entry)) Close(entry);
                _cache.Delete(accountId);
            }
        }

        #endregion

        #region GetGate

        /// <summary>
        ///     Returns the gate of an account.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <returns>The gate.</returns>
        private SemaphoreSlim GetGate(VaultAccount account) => _gates.GetOrAdd(account.Id, _ => new SemaphoreSlim(1, 1));

        #endregion

        #region GetVersion

        /// <summary>
        ///     Returns a value that changes when the account is locked, removed or signed out. It is taken as soon as the user starts
        ///     an operation, so a lock during any later wait counts.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <returns>The value.</returns>
        private (int LockCount, int ForgetCount) GetVersion(VaultAccount account)
        {
            lock (_lock) return (_lockCount, _forgetCounts.GetValueOrDefault(account.Id));
        }

        #endregion

        #region Open

        /// <summary>
        ///     Makes a vault available, unless everything was locked or the user cancelled in the meantime.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="header">The header.</param>
        /// <param name="content">The answer of the sync endpoint.</param>
        /// <param name="userKey">The user key, owned by this service from now on.</param>
        /// <param name="version">The result of <see cref="GetVersion" /> when the operation started.</param>
        /// <param name="isNew">Whether the content has to be stored.</param>
        /// <param name="token">The cancellation token.</param>
        private void Open(VaultAccount account, CacheHeader header, byte[] content, SymmetricKey userKey, (int, int) version, bool isNew, CancellationToken token)
        {
            OpenVault vault;
            var vaultKey = userKey.Copy();
            try
            {
                vault = new OpenVault(content, vaultKey);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                userKey.Dispose();
                vaultKey.Dispose();
                throw new VaultException(VaultError.UnexpectedAnswer);
            }

            lock (_lock)
            {
                if (version != GetVersion(account) || token.IsCancellationRequested)
                {
                    Close((vault, userKey));
                    return;
                }

                try
                {
                    if (isNew) _cache.Write(header, content, userKey);
                }
                catch
                {
                    Close((vault, userKey));
                    throw;
                }

                if (_vaults.Remove(account.Id, out var previous)) Close(previous);
                _vaults[account.Id] = (vault, userKey);
                if (_keepsKeys) StoreKey(account.Id, userKey);
            }

            Changed?.Invoke(this, EventArgs.Empty);
        }

        #endregion

        #region RefreshAsync

        /// <summary>
        ///     Gets a new access token. If the server ended the session, the cached vault is deleted. If the user signed in again in
        ///     the meantime, the answer belongs to the old session and changes nothing.
        /// </summary>
        /// <param name="client">The client.</param>
        /// <param name="account">The account.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The tokens.</returns>
        private async Task<SessionTokens> RefreshAsync(VaultwardenClient client, VaultAccount account, CancellationToken token)
        {
            // The caller's copy may hold an older token.
            var current = _store.TryLoad(out var accounts) ? accounts.Find(stored => stored.Id == account.Id) : null;
            if (current is null || current.RefreshToken.Length == 0) throw new VaultException(VaultError.SessionEnded);

            try
            {
                var tokens = await client.RefreshAsync(current.RefreshToken, token);
                if (tokens.RefreshToken != current.RefreshToken) _store.ReplaceToken(account.Id, current.RefreshToken, tokens.RefreshToken);
                return tokens;
            }
            catch (VaultException exception) when (exception.Error == VaultError.SessionEnded)
            {
                if (!_store.ReplaceToken(account.Id, current.RefreshToken, string.Empty)) throw;

                try
                {
                    Forget(account.Id);
                }
                catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                {
                    // The vault is locked. The next sign-in replaces the file.
                }

                Changed?.Invoke(this, EventArgs.Empty);
                throw;
            }
        }

        #endregion

        #region StoreKey

        /// <summary>
        ///     Stores a key for the next start. If that fails, the vault is open anyway and the password is asked for next time.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <param name="userKey">The user key.</param>
        private void StoreKey(Guid accountId, SymmetricKey userKey)
        {
            try
            {
                _cache.WriteKey(accountId, userKey);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
            {
                // Nothing is lost.
            }
        }

        #endregion

        #region TryUnwrapUserKey

        /// <summary>
        ///     Decrypts the user key.
        /// </summary>
        /// <param name="header">The header.</param>
        /// <param name="masterKey">The master key.</param>
        /// <returns>The user key, or null if the master key does not fit.</returns>
        private static SymmetricKey? TryUnwrapUserKey(CacheHeader header, byte[] masterKey)
        {
            try
            {
                return header.UnwrapUserKey(masterKey);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return null;
            }
        }

        #endregion

        #endregion
    }
}
