using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     Stores one encrypted file per account. The content, which is still encrypted by the vault itself, is encrypted again as a
    ///     whole with a key made of the user key and a random secret. That secret and the header are protected with DPAPI. A file
    ///     therefore needs the Windows user and the master password.
    ///     <para>Layout: mark (4 bytes), length of the header (4), protected header, nonce (12), tag (16), content.</para>
    /// </summary>
    /// <param name="folder">The folder.</param>
    internal sealed class VaultCache(string folder)
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The mark at the start of a file, with the version of the layout.
        /// </summary>
        private static readonly byte[] Mark = "VWC1"u8.ToArray();

        /// <summary>
        ///     The size of the nonce in bytes.
        /// </summary>
        private const int NonceSize = 12;

        /// <summary>
        ///     The end of the name of a key file.
        /// </summary>
        private const string KeyFile = ".key";

        /// <summary>
        ///     The DPAPI purpose of a key file. The local id of the account follows, so files cannot be swapped.
        /// </summary>
        private const string KeyPurpose = "unlock/";

        /// <summary>
        ///     The end of the name of a file that is not complete yet.
        /// </summary>
        private const string NewFile = ".new";

        /// <summary>
        ///     The DPAPI purpose, and the context of the content key.
        /// </summary>
        private const string Purpose = "cache";

        /// <summary>
        ///     The size of the authentication tag in bytes.
        /// </summary>
        private const int TagSize = 16;

        #endregion

        #region Private Fields

        /// <summary>
        ///     Keeps a file from being replaced while it is read.
        /// </summary>
        private readonly Lock _lock = new();

        #endregion

        #region Public Methods

        #region Delete

        /// <summary>
        ///     Deletes the files of an account.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        public void Delete(Guid accountId)
        {
            lock (_lock)
            {
                if (!Directory.Exists(folder)) return;

                File.Delete(GetKeyPath(accountId));

                // A leftover of an interrupted write goes too.
                File.Delete(GetPath(accountId) + NewFile);
                File.Delete(GetPath(accountId));
            }
        }

        #endregion

        #region DeleteAll

        /// <summary>
        ///     Deletes the files of all accounts.
        /// </summary>
        public void DeleteAll()
        {
            if (!Directory.Exists(folder)) return;
            DeleteKeys();
            foreach (var path in Directory.GetFiles(folder, "*.bin*")) File.Delete(path);
        }

        #endregion

        #region DeleteKeys

        /// <summary>
        ///     Deletes the stored keys of all accounts.
        /// </summary>
        public void DeleteKeys()
        {
            if (!Directory.Exists(folder)) return;
            foreach (var path in Directory.GetFiles(folder, "*" + KeyFile)) File.Delete(path);
        }

        #endregion

        #region ReadContent

        /// <summary>
        ///     Decrypts the content.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="userKey">The user key.</param>
        /// <returns>The answer of the sync endpoint, or null if the file is missing, changed or belongs to another account.</returns>
        public byte[]? ReadContent(VaultAccount account, SymmetricKey userKey)
        {
            if (!TryRead(account, out var file, out var header, out var headerEnd)) return null;

            var key = DeriveKey(userKey, header.FileSecret);
            try
            {
                using var aes = new AesGcm(key, TagSize);
                var content = new byte[file.Length - headerEnd - NonceSize - TagSize];
                aes.Decrypt(file.AsSpan(headerEnd, NonceSize), file.AsSpan(headerEnd + NonceSize + TagSize), file.AsSpan(headerEnd + NonceSize, TagSize), content, file.AsSpan(0, headerEnd));
                return content;
            }
            catch (CryptographicException)
            {
                return null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(header.FileSecret);
            }
        }

        #endregion

        #region ReadHeader

        /// <summary>
        ///     Reads the header.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <returns>The header, or null if the file is missing, changed or belongs to another account.</returns>
        public CacheHeader? ReadHeader(VaultAccount account) => TryRead(account, out _, out var header, out _) ? header : null;

        #endregion

        #region ReadKey

        /// <summary>
        ///     Reads the stored key of an account.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <returns>The user key, or null if there is none or it cannot be read.</returns>
        public SymmetricKey? ReadKey(Guid accountId)
        {
            byte[]? data = null;
            try
            {
                return File.Exists(GetKeyPath(accountId)) && DpapiProtector.TryUnprotect(File.ReadAllBytes(GetKeyPath(accountId)), KeyPurpose + accountId.ToString("N"), out data) ? SymmetricKey.FromStored(data) : null;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        #endregion

        #region Write

        /// <summary>
        ///     Encrypts and stores the content with a new secret and nonce. The old file is replaced only when the new one is complete.
        /// </summary>
        /// <param name="header">The header.</param>
        /// <param name="content">The answer of the sync endpoint.</param>
        /// <param name="userKey">The user key.</param>
        public void Write(CacheHeader header, byte[] content, SymmetricKey userKey)
        {
            var secret = RandomNumberGenerator.GetBytes(32);
            var key = DeriveKey(userKey, secret);
            var plainHeader = JsonSerializer.SerializeToUtf8Bytes(new CacheHeader { AccountId = header.AccountId, Server = header.Server, Revision = header.Revision, Salt = header.Salt, Kdf = header.Kdf, WrappedUserKey = header.WrappedUserKey, FileSecret = secret });
            try
            {
                var protectedHeader = DpapiProtector.Protect(plainHeader, Purpose);
                var headerEnd = Mark.Length + sizeof(int) + protectedHeader.Length;
                var file = new byte[headerEnd + NonceSize + TagSize + content.Length];
                Mark.CopyTo(file, 0);
                BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(Mark.Length), protectedHeader.Length);
                protectedHeader.CopyTo(file, Mark.Length + sizeof(int));
                RandomNumberGenerator.Fill(file.AsSpan(headerEnd, NonceSize));

                using var aes = new AesGcm(key, TagSize);
                aes.Encrypt(file.AsSpan(headerEnd, NonceSize), content, file.AsSpan(headerEnd + NonceSize + TagSize), file.AsSpan(headerEnd + NonceSize, TagSize), file.AsSpan(0, headerEnd));

                lock (_lock)
                {
                    Directory.CreateDirectory(folder);
                    var path = GetPath(header.AccountId);
                    try
                    {
                        File.WriteAllBytes(path + NewFile, file);
                        File.Move(path + NewFile, path, true);
                    }
                    catch
                    {
                        File.Delete(path + NewFile);
                        throw;
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(secret);
                CryptographicOperations.ZeroMemory(plainHeader);
            }
        }

        #endregion

        #region WriteKey

        /// <summary>
        ///     Stores the user key, readable only for the current Windows user. Only used if the user wants to stay unlocked.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <param name="userKey">The user key.</param>
        public void WriteKey(Guid accountId, SymmetricKey userKey)
        {
            var data = userKey.ToStored();
            try
            {
                Directory.CreateDirectory(folder);
                File.WriteAllBytes(GetKeyPath(accountId), DpapiProtector.Protect(data, KeyPurpose + accountId.ToString("N")));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        #endregion

        #endregion

        #region Private Methods

        #region DeriveKey

        /// <summary>
        ///     Derives the key of the content. It needs the user key as well as the secret of the file.
        /// </summary>
        /// <param name="userKey">The user key.</param>
        /// <param name="secret">The secret of the file.</param>
        /// <returns>The key.</returns>
        private static byte[] DeriveKey(SymmetricKey userKey, byte[] secret)
        {
            byte[] material = [.. userKey.EncryptionKey, .. userKey.MacKey];
            try
            {
                return HKDF.DeriveKey(HashAlgorithmName.SHA256, material, 32, secret, "Flow.Launcher.Plugin.Vaultwarden/v1/cache"u8.ToArray());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(material);
            }
        }

        #endregion

        #region GetKeyPath

        /// <summary>
        ///     Returns the path of a key file.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <returns>The path.</returns>
        private string GetKeyPath(Guid accountId) => Path.Combine(folder, $"{accountId:N}{KeyFile}");

        #endregion

        #region GetPath

        /// <summary>
        ///     Returns the path of a file. The local id is random and tells nothing about the account.
        /// </summary>
        /// <param name="accountId">The local id.</param>
        /// <returns>The path.</returns>
        private string GetPath(Guid accountId) => Path.Combine(folder, $"{accountId:N}.bin");

        #endregion

        #region TryRead

        /// <summary>
        ///     Reads a file and checks that it belongs to the account.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="file">The bytes of the file.</param>
        /// <param name="header">The header.</param>
        /// <param name="headerEnd">Where the header ends.</param>
        /// <returns>True if the header is valid.</returns>
        private bool TryRead(VaultAccount account, out byte[] file, out CacheHeader header, out int headerEnd)
        {
            (file, header, headerEnd) = ([], null!, 0);
            try
            {
                lock (_lock) file = File.ReadAllBytes(GetPath(account.Id));
                var start = Mark.Length + sizeof(int);
                if (file.Length < start || !file.AsSpan(0, Mark.Length).SequenceEqual(Mark)) return false;

                var length = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(Mark.Length));
                if (length <= 0 || length > file.Length - start - NonceSize - TagSize) return false;

                headerEnd = start + length;
                if (!DpapiProtector.TryUnprotect(file[start..headerEnd], Purpose, out var plainHeader)) return false;

                header = JsonSerializer.Deserialize<CacheHeader>(plainHeader)!;
                CryptographicOperations.ZeroMemory(plainHeader);
                return header.AccountId == account.Id && header.Server == account.Server;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
            {
                return false;
            }
        }

        #endregion

        #endregion
    }
}
