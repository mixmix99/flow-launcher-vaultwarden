using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks unlocking, the encrypted cache and locking.
    /// </summary>
    public sealed class VaultServiceTests : IDisposable
    {
        #region Private Fields

        /// <summary>
        ///     The account.
        /// </summary>
        private readonly VaultAccount _account = new() { Name = "account-plain", Server = new Uri("https://vault.example.com/"), Email = VaultBuilder.Email, RefreshToken = "refresh-secret" };

        /// <summary>
        ///     The synthetic vault.
        /// </summary>
        private readonly VaultBuilder _builder = new VaultBuilder().AddLogin("item-plain", "login-plain", "password-plain").AddLogin("shared-plain", "shared-user", "shared-password", true, true);

        /// <summary>
        ///     A new folder for the cache.
        /// </summary>
        private readonly string _folder = Path.Combine(Path.GetTempPath(), "vw-test-" + Guid.NewGuid().ToString("N"));

        /// <summary>
        ///     The fake server.
        /// </summary>
        private readonly FakeServer _server = new();

        /// <summary>
        ///     The service.
        /// </summary>
        private readonly VaultService _service;

        /// <summary>
        ///     The account storage.
        /// </summary>
        private readonly AccountStore _store;

        /// <summary>
        ///     The stored accounts.
        /// </summary>
        private string? _stored;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the service with one account.
        /// </summary>
        public VaultServiceTests()
        {
            _store = new AccountStore(() => _stored, value => _stored = value);
            _store.Save(_account);
            _service = CreateService();
        }

        /// <summary>
        ///     Deletes the cache.
        /// </summary>
        public void Dispose()
        {
            _service.Dispose();
            if (Directory.Exists(_folder)) Directory.Delete(_folder, true);
        }

        #endregion

        #region Public Methods

        #region Cache_ChangedAnywhere_IsNotUsed

        /// <summary>
        ///     A change at any place, or a cut file, makes the cache unusable. The vault is then loaded from the server again.
        /// </summary>
        [Theory]
        [InlineData(0.0)]
        [InlineData(0.001)]
        [InlineData(0.02)]
        [InlineData(0.5)]
        [InlineData(1.0)]
        [InlineData(-1.0)]
        public async Task Cache_ChangedAnywhere_IsNotUsed(double position)
        {
            await UnlockOnlineAsync();
            _service.Lock();
            var path = Directory.GetFiles(_folder).Single();
            var bytes = await File.ReadAllBytesAsync(path);
            if (position < 0) bytes = bytes[..^1];
            else bytes[(int)(position * (bytes.Length - 1))] ^= 1;
            await File.WriteAllBytesAsync(path, bytes);

            // The server cannot be reached, so nothing may be opened.
            var exception = await Assert.ThrowsAsync<VaultException>(() => UnlockAsync());
            Assert.Equal(VaultError.Unreachable, exception.Error);
            Assert.Null(_service.Find(_account.Id));
            Assert.Empty(Directory.GetFiles(_folder));

            await UnlockOnlineAsync();
            Assert.NotNull(_service.Find(_account.Id));
        }

        #endregion

        #region Cache_File_ContainsNothingReadable

        /// <summary>
        ///     No name, address, token, key or structure can be found in the files on disk, and writing twice gives different files.
        /// </summary>
        [Fact]
        public async Task Cache_File_ContainsNothingReadable()
        {
            await UnlockOnlineAsync();
            var first = await File.ReadAllBytesAsync(Directory.GetFiles(_folder).Single());
            var text = Encoding.Latin1.GetString(first) + _stored;
            foreach (var plain in new[] { "plain", "example.com", "shared", "org-1", "ciphers", "profile", "organization", "kdfType", "iterations", "refresh-secret", "access-secret", VaultBuilder.Password, Encoding.Latin1.GetString(_builder.UserKey), Convert.ToBase64String(_builder.UserKey)[..20] })
                Assert.DoesNotContain(plain, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("plain", Path.GetFileName(Directory.GetFiles(_folder).Single()));

            await File.WriteAllBytesAsync(Directory.GetFiles(_folder).Single() + ".new", first);
            _service.Remove(_account.Id);
            Assert.Empty(Directory.GetFiles(_folder));
            _store.Save(_account);
            await UnlockOnlineAsync();
            var second = await File.ReadAllBytesAsync(Directory.GetFiles(_folder).Single());
            Assert.NotEqual(first[^100..], second[^100..]);
        }

        #endregion

        #region Cache_OfAnotherAccount_IsNotUsed

        /// <summary>
        ///     A file cannot be used for another account, even with the same password.
        /// </summary>
        [Fact]
        public async Task Cache_OfAnotherAccount_IsNotUsed()
        {
            await UnlockOnlineAsync();
            var other = new VaultAccount { Name = "other", Server = _account.Server, Email = _account.Email, RefreshToken = "other" };
            _store.Save(other);
            File.Copy(Directory.GetFiles(_folder).Single(), Path.Combine(_folder, $"{other.Id:N}.bin"));

            await Assert.ThrowsAsync<VaultException>(() => _service.UnlockAsync(other, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None));

            Assert.Null(_service.Find(other.Id));
        }

        #endregion

        #region Lock_AfterUse_MakesSecretsUnreadable

        /// <summary>
        ///     After locking, even a vault object that is still held cannot decrypt anything.
        /// </summary>
        [Fact]
        public async Task Lock_AfterUse_MakesSecretsUnreadable()
        {
            await UnlockOnlineAsync();
            var vault = _service.Find(_account.Id)!;
            var item = vault.Items[0];
            var field = vault.GetFields(item).Single(candidate => candidate.Key == VaultField.Password);
            Assert.Equal("password-plain", vault.Read(item, field));

            _service.Lock();

            Assert.Null(_service.Find(_account.Id));
            Assert.Throws<ObjectDisposedException>(() => vault.Read(item, field));
        }

        #endregion

        #region Lock_WhileLoading_StaysLocked

        /// <summary>
        ///     Locking while the vault is loading wins: it does not open afterwards, and nothing is stored.
        /// </summary>
        [Fact]
        public async Task Lock_WhileLoading_StaysLocked()
        {
            AnswerWithVault(1);
            _server.BeforeAnswer = path =>
            {
                if (path.StartsWith("/api/sync", StringComparison.Ordinal)) _service.Lock();
            };

            await UnlockAsync();

            Assert.Null(_service.Find(_account.Id));
            Assert.False(Directory.Exists(_folder) && Directory.GetFiles(_folder) is { Length: > 0 });
        }

        #endregion

        #region Remove_WhileLoading_LeavesNoFile

        /// <summary>
        ///     Removing an account while its vault is loading leaves no file behind.
        /// </summary>
        [Fact]
        public async Task Remove_WhileLoading_LeavesNoFile()
        {
            AnswerWithVault(1);
            _server.BeforeAnswer = path =>
            {
                if (path.StartsWith("/api/sync", StringComparison.Ordinal)) _service.Remove(_account.Id);
            };

            await UnlockAsync();

            Assert.Null(_service.Find(_account.Id));
            Assert.False(Directory.Exists(_folder) && Directory.GetFiles(_folder) is { Length: > 0 });
        }

        #endregion

        #region Unlock_OtherServerHangs_IsNotBlocked

        /// <summary>
        ///     A server that does not answer does not block the other accounts.
        /// </summary>
        [Fact]
        public async Task Unlock_OtherServerHangs_IsNotBlocked()
        {
            var hanging = new VaultAccount { Name = "hanging", Server = new Uri("https://hanging.example.com/"), Email = VaultBuilder.Email, RefreshToken = "hanging" };
            _store.Save(hanging);
            using var reached = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            var slowServer = new FakeServer { BeforeAnswer = _ => { reached.Set(); release.Wait(); } }.Answer(HttpStatusCode.BadGateway, "");
            using var service = new VaultService(_store, _folder, server => new VaultwardenClient(server, server == hanging.Server ? slowServer : _server));
            var blocked = Task.Run(() => service.UnlockAsync(hanging, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None));
            Assert.True(reached.Wait(5000));

            AnswerWithVault(1);
            await service.UnlockAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

            Assert.NotNull(service.Find(_account.Id));
            release.Set();
            await Assert.ThrowsAsync<VaultException>(() => blocked);
        }

        #endregion

        #region Sync_RevokedSession_DeletesCache

        /// <summary>
        ///     When the server ended the session, the vault is locked and its file deleted. A server that is only unreachable, or a
        ///     proxy that answers instead, changes nothing.
        /// </summary>
        [Fact]
        public async Task Sync_RevokedSession_DeletesCache()
        {
            await UnlockOnlineAsync();

            await Assert.ThrowsAsync<VaultException>(() => _service.SyncAsync(_account, CancellationToken.None));
            foreach (var answer in new[] { "<html>proxy</html>", """{"status":"401","message":"authentication required"}""" })
            {
                _server.Answer(HttpStatusCode.Unauthorized, answer);
                await Assert.ThrowsAsync<VaultException>(() => _service.SyncAsync(_account, CancellationToken.None));
            }

            Assert.NotNull(_service.Find(_account.Id));
            Assert.Single(Directory.GetFiles(_folder));

            _server.Answer(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""");
            var exception = await Assert.ThrowsAsync<VaultException>(() => _service.SyncAsync(_account, CancellationToken.None));

            Assert.Equal(VaultError.SessionEnded, exception.Error);
            Assert.Null(_service.Find(_account.Id));
            Assert.Empty(Directory.GetFiles(_folder));
            Assert.True(_store.TryLoad(out var accounts));
            Assert.Empty(Assert.Single(accounts).RefreshToken);
        }

        #endregion

        #region Sync_AfterNewSignIn_KeepsNewToken

        /// <summary>
        ///     A late answer for the old session does not remove the token of a new sign-in.
        /// </summary>
        [Fact]
        public async Task Sync_AfterNewSignIn_KeepsNewToken()
        {
            await UnlockOnlineAsync();
            _server.BeforeAnswer = _ => _store.Save(_account.WithToken("new-token"));
            _server.Answer(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""");

            await Assert.ThrowsAsync<VaultException>(() => _service.SyncAsync(_account, CancellationToken.None));

            Assert.True(_store.TryLoad(out var accounts));
            Assert.Equal("new-token", Assert.Single(accounts).RefreshToken);
            Assert.NotNull(_service.Find(_account.Id));
        }

        #endregion

        #region Sync_MalformedAnswer_KeepsGoodCache

        /// <summary>
        ///     Answers with missing or impossible values are refused with a clear error, and the good file stays.
        /// </summary>
        [Theory]
        [InlineData("\"iterations\":5000", "\"iterations\":1.5")]
        [InlineData("\"iterations\":5000", "\"iterations\":1")]
        [InlineData("\"salt\":\"user@example.com\"", "\"salt\":null")]
        [InlineData("\"masterKeyWrappedUserKey\"", "\"masterKeyWrappedUserKey\":null,\"other\"")]
        [InlineData("\"ciphers\":[", "\"ciphers\":null,\"other\":[")]
        public async Task Sync_MalformedAnswer_KeepsGoodCache(string original, string changed)
        {
            await UnlockOnlineAsync();
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, _builder.Build().Replace(original, changed));

            var exception = await Assert.ThrowsAsync<VaultException>(() => _service.SyncAsync(_account, CancellationToken.None));

            Assert.Equal(VaultError.UnexpectedAnswer, exception.Error);
            _service.Lock();
            await UnlockAsync();
            Assert.NotNull(_service.Find(_account.Id));
        }

        #endregion

        #region Sync_NewUserKey_LocksAndLoadsAgain

        /// <summary>
        ///     When the user key was replaced on the server, the vault is locked instead of showing unreadable items, and the master
        ///     password opens the new one.
        /// </summary>
        [Fact]
        public async Task Sync_NewUserKey_LocksAndLoadsAgain()
        {
            await UnlockOnlineAsync();
            var upgraded = new VaultBuilder().AddLogin("upgraded", "user", "password").Build();
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, upgraded);

            await _service.SyncAsync(_account, CancellationToken.None);
            Assert.Null(_service.Find(_account.Id));
            Assert.Empty(Directory.GetFiles(_folder));

            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, upgraded);
            await UnlockAsync();
            Assert.Equal("upgraded", Assert.Single(_service.Find(_account.Id)!.Items).Name);
        }

        #endregion

        #region Sync_Unchanged_DoesNotDownload

        /// <summary>
        ///     The vault is only loaded again if it changed, and it stays open meanwhile.
        /// </summary>
        [Fact]
        public async Task Sync_Unchanged_DoesNotDownload()
        {
            await UnlockOnlineAsync();
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "1");
            await _service.SyncAsync(_account, CancellationToken.None);
            Assert.Single(_server.Requests, request => request.Path.StartsWith("/api/sync", StringComparison.Ordinal));

            _builder.AddLogin("new-item", "new", "new");
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "2");
            AnswerWithVault(2, false);
            await _service.SyncAsync(_account, CancellationToken.None);

            Assert.Contains(_service.Find(_account.Id)!.Items, item => item.Name == "new-item");
        }

        #endregion

        #region Unlock_FromCache_WorksOffline

        /// <summary>
        ///     The cached vault opens without the server, also in a new process, and only with the right password.
        /// </summary>
        [Fact]
        public async Task Unlock_FromCache_WorksOffline()
        {
            await UnlockOnlineAsync();
            using var restarted = CreateService();
            var wrong = "wrong"u8.ToArray();
            var exception = await Assert.ThrowsAsync<VaultException>(() => restarted.UnlockAsync(_account, wrong, CancellationToken.None));
            Assert.Equal(VaultError.WrongPassword, exception.Error);
            Assert.All(wrong, value => Assert.Equal(0, value));
            Assert.Single(Directory.GetFiles(_folder));

            var requests = _server.Requests.Count;
            await restarted.UnlockAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None);
            Assert.Equal(["item-plain", "shared-plain"], restarted.Find(_account.Id)!.Items.Select(item => item.Name));
            Assert.Equal(requests, _server.Requests.Count);
        }

        #endregion

        #region File_Download_IsDecryptedAndChecked

        /// <summary>
        ///     A file is loaded from the address the user signed in to, even if the server names another one, and never with the
        ///     access token. A changed file is refused, and unsafe addresses are not used.
        /// </summary>
        [Fact]
        public async Task File_Download_IsDecryptedAndChecked()
        {
            var key = RandomNumberGenerator.GetBytes(64);
            _builder.Items.Clear();
            _builder.AddLogin("with-file", "user", "password", files: [new { id = "file-1", fileName = "", key = VaultBuilder.Encrypt(key, _builder.UserKey), sizeName = "7 Bytes" }]);
            await UnlockOnlineAsync();
            var item = _service.Find(_account.Id)!.Items[0];
            var file = Assert.Single(_service.Find(_account.Id)!.GetFiles(item));
            Assert.Equal(("Unnamed file", "7 Bytes"), (file.Name, file.Size));

            // The key belongs to the user here, but the item has its own key, so it must not open.
            var path = $"/attachments/{item.Id}/file-1";
            var encrypted = Encoding.Latin1.GetString(VaultBuilder.EncryptFile("content"u8.ToArray(), key));
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, $$"""{"url":"http://internal.example{{path}}?token=t"}""").Answer(HttpStatusCode.OK, encrypted);
            await Assert.ThrowsAsync<CryptographicException>(() => _service.LoadFileAsync(_account, item, file, CancellationToken.None));
            Assert.Equal(path + "?token=t", _server.Requests[^1].Path);

            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, """{"url":"http://storage.example/other"}""");
            var exception = await Assert.ThrowsAsync<VaultException>(() => _service.LoadFileAsync(_account, item, file, CancellationToken.None));
            Assert.Equal(VaultError.UnexpectedAnswer, exception.Error);
        }

        #endregion

        #region Unlock_Cancelled_StaysLocked

        /// <summary>
        ///     Closing the window while the password is checked does not open the vault.
        /// </summary>
        [Fact]
        public async Task Unlock_Cancelled_StaysLocked()
        {
            AnswerWithVault(1);
            using var cancellation = new CancellationTokenSource();
            _server.BeforeAnswer = path =>
            {
                if (path.StartsWith("/api/sync", StringComparison.Ordinal)) cancellation.Cancel();
            };
            await Record.ExceptionAsync(() => _service.UnlockAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password), cancellation.Token));
            Assert.Null(_service.Find(_account.Id));

            _server.BeforeAnswer = null;
            await UnlockOnlineAsync();
            for (var attempt = 0; attempt < 50; attempt++)
            {
                _service.Lock();
                using var late = new CancellationTokenSource();
                var unlock = _service.UnlockAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password), late.Token);
                if (unlock.IsCompleted) continue;
                late.Cancel();
                if (_service.Find(_account.Id) is not null) continue; // It was already open when the window closed.
                await Record.ExceptionAsync(() => unlock);
                Assert.Null(_service.Find(_account.Id));
            }
        }

        #endregion

        #region Unlock_LockedWhileWaiting_StaysLocked

        /// <summary>
        ///     An unlock that waits for a hanging synchronization does not open the vault after Windows was locked. With the right
        ///     password for the file, it does not have to wait at all.
        /// </summary>
        [Fact]
        public async Task Unlock_LockedWhileWaiting_StaysLocked()
        {
            await UnlockOnlineAsync();
            using var reached = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            _server.BeforeAnswer = _ => { reached.Set(); release.Wait(); };
            _server.Answer(HttpStatusCode.BadGateway, "");
            var sync = Task.Run(() => _service.SyncAsync(_account, CancellationToken.None));
            Assert.True(reached.Wait(5000));

            _service.Lock();
            await UnlockAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.NotNull(_service.Find(_account.Id));

            _service.Lock();
            File.Delete(Directory.GetFiles(_folder).Single());
            var waiting = UnlockAsync();
            _service.Lock();
            _server.BeforeAnswer = null;
            AnswerWithVault(1);
            release.Set();
            await Assert.ThrowsAsync<VaultException>(() => sync);
            await waiting;

            Assert.Null(_service.Find(_account.Id));
        }

        #endregion

        #region Unlock_PasswordChangedElsewhere_AsksServer

        /// <summary>
        ///     A password that does not fit the file is compared with the server. If the session was ended by the change, the user has
        ///     to sign in again.
        /// </summary>
        [Fact]
        public async Task Unlock_PasswordChangedElsewhere_AsksServer()
        {
            await UnlockOnlineAsync();
            _service.Lock();
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "2").Answer(HttpStatusCode.OK, _builder.Build("new-password"));
            await _service.UnlockAsync(_account, "new-password"u8.ToArray(), CancellationToken.None);
            Assert.NotNull(_service.Find(_account.Id));

            _service.Lock();
            _server.Answer(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""");
            var exception = await Assert.ThrowsAsync<VaultException>(() => _service.UnlockAsync(_account, "newer-password"u8.ToArray(), CancellationToken.None));
            Assert.Equal(VaultError.SessionEnded, exception.Error);
        }

        #endregion

        #region Vault_DamagedField_KeepsOthers

        /// <summary>
        ///     One damaged custom field does not make the password unusable.
        /// </summary>
        [Fact]
        public async Task Vault_DamagedField_KeepsOthers()
        {
            var body = _builder.Build();
            const string start = "\"fields\":[{\"type\":1,\"name\":\"2.";
            var position = body.IndexOf(start, StringComparison.Ordinal) + start.Length;
            body = body[..position] + (body[position] == 'A' ? 'B' : 'A') + body[(position + 1)..];
            _server.Answer(HttpStatusCode.OK, FakeServer.Tokens).Answer(HttpStatusCode.OK, "1").Answer(HttpStatusCode.OK, body);
            await UnlockAsync();

            var vault = _service.Find(_account.Id)!;
            var fields = vault.GetFields(vault.Items[0]);
            Assert.Equal("password-plain", vault.Read(vault.Items[0], fields.Single(field => field.Key == VaultField.Password)));
            Assert.Contains(fields, field => field.Label == "Custom field");
        }

        #endregion

        #region Vault_Items_FollowRules

        /// <summary>
        ///     Organization items, custom fields, one-time codes, hidden passwords, the trash and unknown formats are handled.
        /// </summary>
        [Fact]
        public async Task Vault_Items_FollowRules()
        {
            _builder.AddLogin("hidden-item", "hidden", "hidden-password", true, false, false).AddLogin("deleted", "deleted", "deleted", deleted: true);
            _builder.Items.Add(new { id = "broken", type = 1, name = "9.unknown", login = new { } });
            await UnlockOnlineAsync();
            var vault = _service.Find(_account.Id)!;

            Assert.Equal(3, vault.Items.Count);
            Assert.Equal(1, vault.UnreadableCount);
            var shared = vault.Items[1];
            Assert.Equal(("organization-plain", true, "shared-user"), (shared.Organization, shared.RequiresPassword, shared.UserName));
            var fields = vault.GetFields(shared);
            Assert.Equal(["Username", "Password", "One-time code", "Website", "Hidden field", "Text field", "Notes"], fields.Select(field => field.Label));
            Assert.Equal([false, true, true, false, true, false, true], fields.Select(field => field.IsSecret));
            Assert.Equal("shared-password", vault.Read(shared, fields[1]));
            Assert.Matches("^[0-9]{6}$", vault.Read(shared, fields[2]));
            Assert.Equal("custom-plain", vault.Read(shared, fields[4]));

            var hidden = vault.Items[2];
            Assert.DoesNotContain(vault.GetFields(hidden), field => field.Key == VaultField.Password);
            Assert.Throws<CryptographicException>(() => vault.Read(hidden, fields[1]));
        }

        #endregion

        #region StoredKey_IsOnlyKeptIfWanted

        /// <summary>
        ///     Without the option no key is stored. Turning it on stores the key of an open vault, turning it off deletes it.
        /// </summary>
        [Fact]
        public async Task StoredKey_IsOnlyKeptIfWanted()
        {
            await UnlockOnlineAsync();
            Assert.Empty(Directory.GetFiles(_folder, "*.key"));

            _service.SetKeepsKeys(true);
            var file = Encoding.Latin1.GetString(await File.ReadAllBytesAsync(Directory.GetFiles(_folder, "*.key").Single()));
            Assert.DoesNotContain(Encoding.Latin1.GetString(_builder.UserKey[..32]), file);
            Assert.DoesNotContain(Encoding.Latin1.GetString(_builder.UserKey[32..]), file);

            _service.SetKeepsKeys(false);
            Assert.Empty(Directory.GetFiles(_folder, "*.key"));
            Assert.NotNull(_service.Find(_account.Id));
        }

        #endregion

        #region StoredKey_Restart_OpensOffline

        /// <summary>
        ///     With the option, a new start opens the vault without a password or server, also after an automatic lock. Items marked for
        ///     re-prompt still need the right password.
        /// </summary>
        [Fact]
        public async Task StoredKey_Restart_OpensOffline()
        {
            _service.SetKeepsKeys(true);
            await UnlockOnlineAsync();
            _service.Lock();
            _service.Dispose();

            using var restarted = CreateService();
            restarted.OpenWithStoredKeys();
            Assert.Null(restarted.Find(_account.Id));

            restarted.SetKeepsKeys(true);
            restarted.OpenWithStoredKeys();
            var vault = restarted.Find(_account.Id)!;
            Assert.Equal("password-plain", vault.Read(vault.Items[0], vault.GetFields(vault.Items[0]).Single(field => field.Key == VaultField.Password)));
            Assert.False(await restarted.CheckPasswordAsync(_account, "wrong"u8.ToArray()));
        }

        #endregion

        #region StoredKey_LockedByUserOrRemoved_IsDeleted

        /// <summary>
        ///     Locking by hand and removing the account delete the stored key, so nothing opens at the next start.
        /// </summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task StoredKey_LockedByUserOrRemoved_IsDeleted(bool isLock)
        {
            _service.SetKeepsKeys(true);
            await UnlockOnlineAsync();
            Assert.Single(Directory.GetFiles(_folder, "*.key"));

            if (isLock) _service.LockAndForgetKeys();
            else _service.Remove(_account.Id);

            Assert.Empty(Directory.GetFiles(_folder, "*.key"));
            _service.OpenWithStoredKeys();
            Assert.Null(_service.Find(_account.Id));
        }

        #endregion

        #region StoredKey_DamagedOrOfAnotherAccount_IsNotUsed

        /// <summary>
        ///     A changed key file, or one of another account, opens nothing and does not stop the start.
        /// </summary>
        [Fact]
        public async Task StoredKey_DamagedOrOfAnotherAccount_IsNotUsed()
        {
            _service.SetKeepsKeys(true);
            await UnlockOnlineAsync();
            _service.Lock();
            var path = Directory.GetFiles(_folder, "*.key").Single();
            var other = new VaultAccount { Name = "other", Server = _account.Server, Email = _account.Email, RefreshToken = "other" };
            _store.Save(other);
            File.Copy(path, Path.Combine(_folder, $"{other.Id:N}.key"));
            File.Copy(Path.ChangeExtension(path, ".bin"), Path.Combine(_folder, $"{other.Id:N}.bin"));
            var bytes = await File.ReadAllBytesAsync(path);
            bytes[^20] ^= 1;
            await File.WriteAllBytesAsync(path, bytes);

            _service.OpenWithStoredKeys();

            Assert.Null(_service.Find(_account.Id));
            Assert.Null(_service.Find(other.Id));
        }

        #endregion

        #region CheckPassword_OnlyRightOne_IsAccepted

        /// <summary>
        ///     The check for protected items accepts only the right password.
        /// </summary>
        [Fact]
        public async Task CheckPassword_OnlyRightOne_IsAccepted()
        {
            await UnlockOnlineAsync();

            Assert.True(await _service.CheckPasswordAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password)));
            Assert.False(await _service.CheckPasswordAsync(_account, "wrong"u8.ToArray()));
        }

        #endregion

        #endregion

        #region Private Methods

        #region AnswerWithVault

        /// <summary>
        ///     Prepares the answers for loading the vault.
        /// </summary>
        /// <param name="revision">The revision.</param>
        /// <param name="withTokens">Whether tokens are asked for first.</param>
        private void AnswerWithVault(long revision, bool withTokens = true)
        {
            if (withTokens) _server.Answer(HttpStatusCode.OK, FakeServer.Tokens);
            _server.Answer(HttpStatusCode.OK, revision.ToString()).Answer(HttpStatusCode.OK, _builder.Build());
        }

        #endregion

        #region CreateService

        /// <summary>
        ///     Creates a service on the same storage.
        /// </summary>
        /// <returns>The service.</returns>
        private VaultService CreateService() => new(_store, _folder, server => new VaultwardenClient(server, _server));

        #endregion

        #region UnlockAsync

        /// <summary>
        ///     Unlocks with the right password.
        /// </summary>
        private Task UnlockAsync() => _service.UnlockAsync(_account, Encoding.UTF8.GetBytes(VaultBuilder.Password), CancellationToken.None);

        #endregion

        #region UnlockOnlineAsync

        /// <summary>
        ///     Unlocks while the server answers.
        /// </summary>
        private async Task UnlockOnlineAsync()
        {
            AnswerWithVault(1);
            await UnlockAsync();
        }

        #endregion

        #endregion
    }
}
