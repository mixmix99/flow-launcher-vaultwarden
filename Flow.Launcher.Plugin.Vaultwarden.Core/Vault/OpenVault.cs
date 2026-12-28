using System.Security.Cryptography;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     An unlocked vault. Holds the keys until it is disposed; secrets are decrypted only when they are read.
    /// </summary>
    public sealed class OpenVault : IDisposable
    {
        #region Public Properties

        /// <summary>
        ///     The items, without deleted and archived ones.
        /// </summary>
        public IReadOnlyList<VaultItem> Items { get; }

        /// <summary>
        ///     How many items could not be decrypted, for example because of an unknown format.
        /// </summary>
        public int UnreadableCount { get; }

        #endregion

        #region Private Fields

        /// <summary>
        ///     Whether the keys are cleared.
        /// </summary>
        private bool _isDisposed;

        /// <summary>
        ///     Keeps the keys from being cleared while a value is read.
        /// </summary>
        private readonly Lock _lock = new();

        /// <summary>
        ///     The keys of the organizations, by id.
        /// </summary>
        private readonly Dictionary<string, SymmetricKey> _organizationKeys = [];

        /// <summary>
        ///     The key of the user.
        /// </summary>
        private readonly SymmetricKey _userKey;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Opens a vault.
        /// </summary>
        /// <param name="content">The answer of the sync endpoint.</param>
        /// <param name="userKey">The user key, owned by this object.</param>
        internal OpenVault(ReadOnlyMemory<byte> content, SymmetricKey userKey)
        {
            _userKey = userKey;
            using var document = JsonDocument.Parse(content);
            var profile = document.RootElement.GetProperty("profile");
            var organizations = ReadOrganizations(profile);
            var items = new List<VaultItem>();
            foreach (var source in document.RootElement.GetProperty("ciphers").EnumerateArray())
            {
                if (HasValue(source, "deletedDate") || HasValue(source, "archivedDate")) continue;

                try
                {
                    items.Add(ReadItem(source.Clone(), organizations));
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    UnreadableCount++;
                }
            }

            Items = items;
        }

        /// <summary>
        ///     Clears the keys.
        /// </summary>
        public void Dispose()
        {
            lock (_lock)
            {
                _isDisposed = true;
                _userKey.Dispose();
                foreach (var key in _organizationKeys.Values) key.Dispose();
            }
        }

        #endregion

        #region Public Methods

        #region DecryptFile

        /// <summary>
        ///     Decrypts the content of a file.
        /// </summary>
        /// <param name="item">The item.</param>
        /// <param name="file">The file.</param>
        /// <param name="data">The encrypted content.</param>
        /// <returns>The content.</returns>
        public byte[] DecryptFile(VaultItem item, VaultFile file, byte[] data) => Use(item, content => content.DecryptFile(file.Id, data));

        #endregion

        #region GetFields

        /// <summary>
        ///     Lists the fields of an item, without secrets the organization hides.
        /// </summary>
        /// <param name="item">The item.</param>
        /// <returns>The fields.</returns>
        public IReadOnlyList<VaultField> GetFields(VaultItem item) => Use(item, content => content.GetFields().Where(field => !field.IsSecret || !item.HidesSecrets || field.Key == VaultField.Notes).ToList());

        #endregion

        #region GetFiles

        /// <summary>
        ///     Lists the files of an item.
        /// </summary>
        /// <param name="item">The item.</param>
        /// <returns>The files.</returns>
        public IReadOnlyList<VaultFile> GetFiles(VaultItem item) => Use(item, content => content.GetFiles());

        #endregion

        #region IsKeyOf

        /// <summary>
        ///     Tells whether a user key belongs to a vault, by opening the private key in it.
        /// </summary>
        /// <param name="content">The answer of the sync endpoint.</param>
        /// <param name="userKey">The user key.</param>
        /// <returns>True if it belongs to the vault.</returns>
        internal static bool IsKeyOf(ReadOnlyMemory<byte> content, SymmetricKey userKey)
        {
            try
            {
                using var document = JsonDocument.Parse(content);
                CryptographicOperations.ZeroMemory(EncryptedText.Decrypt(document.RootElement.GetProperty("profile").GetProperty("privateKey").GetString()!, userKey).Data);
                return true;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return false;
            }
        }

        #endregion

        #region Read

        /// <summary>
        ///     Decrypts one value. A one-time code is computed for the current time.
        /// </summary>
        /// <param name="item">The item.</param>
        /// <param name="field">The field.</param>
        /// <returns>The value.</returns>
        public string Read(VaultItem item, VaultField field)
        {
            if (item.HidesSecrets && field.IsSecret && field.Key != VaultField.Notes) throw new CryptographicException("The organization hides this value.");

            var value = Use(item, content => content.Read(field.Key)) ?? string.Empty;
            return field.Key == VaultField.OneTimeCode && item.Type == VaultItemType.Login ? OneTimeCode.Compute(value, DateTimeOffset.UtcNow) : value;
        }

        #endregion

        #endregion

        #region Private Methods

        #region GetKey

        /// <summary>
        ///     Finds the key of an item.
        /// </summary>
        /// <param name="source">The item as sent by the server.</param>
        /// <returns>The key.</returns>
        private SymmetricKey GetKey(JsonElement source)
        {
            if (!HasValue(source, "organizationId")) return _userKey;
            return _organizationKeys.TryGetValue(source.GetProperty("organizationId").GetString()!, out var key) ? key : throw new CryptographicException("The key of the organization is missing.");
        }

        #endregion

        #region HasValue

        /// <summary>
        ///     Tells whether a property exists and is not null.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property.</param>
        /// <returns>True if it has a value.</returns>
        private static bool HasValue(JsonElement element, string name) => element.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null;

        #endregion

        #region ReadItem

        /// <summary>
        ///     Reads the searchable values of an item.
        /// </summary>
        /// <param name="source">The item as sent by the server.</param>
        /// <param name="organizations">The names of the organizations, by id.</param>
        /// <returns>The item.</returns>
        private VaultItem ReadItem(JsonElement source, Dictionary<string, string> organizations)
        {
            using var content = new ItemContent(source, GetKey(source));
            var type = (VaultItemType)source.GetProperty("type").GetInt32();
            var requiresPassword = HasValue(source, "reprompt") && source.GetProperty("reprompt").GetInt32() != 0;
            return new VaultItem
            {
                Notes = requiresPassword ? null : content.GetNotes(),
                Id = source.GetProperty("id").GetString() ?? string.Empty,
                Type = type,
                Name = content.GetName(),
                UserName = type == VaultItemType.Login ? content.TryRead(VaultField.UserName) : null,
                Websites = content.GetWebsites(),
                Organization = HasValue(source, "organizationId") ? organizations.GetValueOrDefault(source.GetProperty("organizationId").GetString()!) : null,
                RequiresPassword = requiresPassword,
                HidesSecrets = source.TryGetProperty("viewPassword", out var view) && view.ValueKind == JsonValueKind.False,
                Source = source
            };
        }

        #endregion

        #region ReadOrganizations

        /// <summary>
        ///     Decrypts the keys of the organizations. One that cannot be read is left out, and its items count as unreadable.
        /// </summary>
        /// <param name="profile">The profile.</param>
        /// <returns>The names of the organizations, by id.</returns>
        private Dictionary<string, string> ReadOrganizations(JsonElement profile)
        {
            var names = new Dictionary<string, string>();
            if (!HasValue(profile, "organizations") || !HasValue(profile, "privateKey")) return names;

            using var rsa = RSA.Create();
            byte[] privateKey = [];
            try
            {
                (privateKey, _) = EncryptedText.Decrypt(profile.GetProperty("privateKey").GetString()!, _userKey);
                rsa.ImportPkcs8PrivateKey(privateKey, out _);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return names;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKey);
            }

            foreach (var organization in profile.GetProperty("organizations").EnumerateArray())
            {
                try
                {
                    var id = organization.GetProperty("id").GetString()!;
                    names[id] = organization.GetProperty("name").GetString() ?? string.Empty;
                    _organizationKeys[id] = EncryptedText.DecryptKey(organization.GetProperty("key").GetString()!, rsa);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    // The items of this organization are counted as unreadable.
                }
            }

            return names;
        }

        #endregion

        #region Use

        /// <summary>
        ///     Opens an item for a moment.
        /// </summary>
        /// <param name="item">The item.</param>
        /// <param name="action">What to do with it.</param>
        /// <returns>The result.</returns>
        private T Use<T>(VaultItem item, Func<ItemContent, T> action)
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_isDisposed, this);
                using var content = new ItemContent(item.Source, GetKey(item.Source));
                return action(content);
            }
        }

        #endregion

        #endregion
    }
}
