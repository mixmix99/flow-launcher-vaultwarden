using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     Reads one item. The classic format encrypts each value on its own; the newer one encrypts all of them together. Both are
    ///     brought to the same shape here, and classic values are decrypted one by one when asked for.
    /// </summary>
    internal sealed class ItemContent : IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The property that holds the values of each kind, and its fields: key, label, secret.
        /// </summary>
        private static readonly Dictionary<VaultItemType, (string Property, (string Key, string Label, bool IsSecret)[] Fields)> Layouts = new()
        {
            [VaultItemType.Login] = ("login", [(VaultField.UserName, "Username", false), (VaultField.Password, "Password", true), (VaultField.OneTimeCode, "One-time code", true)]),
            [VaultItemType.SecureNote] = ("secureNote", []),
            [VaultItemType.Card] = ("card", [("number", "Card number", true), ("code", "Security code", true), ("cardholderName", "Cardholder", false), ("brand", "Brand", false), ("expMonth", "Expiry month", false), ("expYear", "Expiry year", false)]),
            [VaultItemType.Identity] = ("identity", [("title", "Title", false), ("firstName", "First name", false), ("middleName", "Middle name", false), ("lastName", "Last name", false), ("username", "Username", false), ("company", "Company", false), ("email", "Email", false), ("phone", "Phone", false), ("address1", "Address 1", false), ("address2", "Address 2", false), ("address3", "Address 3", false), ("city", "City", false), ("state", "State", false), ("postalCode", "Postal code", false), ("country", "Country", false), ("ssn", "Social security number", true), ("passportNumber", "Passport number", true), ("licenseNumber", "License number", true)]),
            [VaultItemType.SshKey] = ("sshKey", [("publicKey", "Public key", false), ("privateKey", "Private key", true), ("keyFingerprint", "Fingerprint", false), ("fingerprint", "Fingerprint", false)]),
            [VaultItemType.BankAccount] = ("bankAccount", [("accountNumber", "Account number", true), ("iban", "IBAN", true), ("pin", "PIN", true), ("bankName", "Bank", false), ("nameOnAccount", "Name on account", false), ("accountType", "Account type", false), ("routingNumber", "Routing number", false), ("branchNumber", "Branch number", false), ("swiftCode", "SWIFT code", false), ("bankContactPhone", "Bank phone", false)]),
            [VaultItemType.DriversLicense] = ("driversLicense", [("licenseNumber", "License number", true), ("firstName", "First name", false), ("middleName", "Middle name", false), ("lastName", "Last name", false), ("dateOfBirth", "Date of birth", true), ("issuingCountry", "Issuing country", false), ("issuingState", "Issuing state", false), ("issueDate", "Issue date", false), ("expirationDate", "Expiration date", false), ("issuingAuthority", "Issuing authority", false), ("licenseClass", "License class", false)]),
            [VaultItemType.Passport] = ("passport", [("passportNumber", "Passport number", true), ("nationalIdentificationNumber", "National identification number", true), ("surname", "Surname", false), ("givenName", "Given name", false), ("dateOfBirth", "Date of birth", true), ("sex", "Sex", false), ("birthPlace", "Birth place", false), ("nationality", "Nationality", false), ("issuingCountry", "Issuing country", false), ("passportType", "Passport type", false), ("issuingAuthority", "Issuing authority", false), ("issueDate", "Issue date", false), ("expirationDate", "Expiration date", false)])
        };

        /// <summary>
        ///     The start of the keys of custom fields, followed by their position.
        /// </summary>
        private const string CustomField = "field:";

        /// <summary>
        ///     How deep values may be nested. Without a limit, a crafted item could end the whole program.
        /// </summary>
        private const int MaxDepth = 32;

        #endregion

        #region Private Fields

        /// <summary>
        ///     The item's own key, or null if its values use the key of the vault.
        /// </summary>
        private readonly SymmetricKey? _itemKey;

        /// <summary>
        ///     Whether the values are already decrypted.
        /// </summary>
        private readonly bool _isPlain;

        /// <summary>
        ///     The name, notes and custom fields.
        /// </summary>
        private readonly JsonElement _root;

        /// <summary>
        ///     The item as sent by the server.
        /// </summary>
        private readonly JsonElement _source;

        /// <summary>
        ///     The kind of the item.
        /// </summary>
        private readonly VaultItemType _type;

        /// <summary>
        ///     The values that depend on the kind.
        /// </summary>
        private readonly JsonElement _values;

        /// <summary>
        ///     The key of the user or organization.
        /// </summary>
        private readonly SymmetricKey _vaultKey;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Opens an item.
        /// </summary>
        /// <param name="source">The item as sent by the server.</param>
        /// <param name="vaultKey">The key of the user or organization.</param>
        public ItemContent(JsonElement source, SymmetricKey vaultKey)
        {
            _vaultKey = vaultKey;
            _source = source;
            _type = (VaultItemType)source.GetProperty("type").GetInt32();
            if (!Layouts.TryGetValue(_type, out var layout)) throw new CryptographicException("The kind of item is not supported.");
            if (GetText(source, "key") is { Length: > 0 } key) _itemKey = EncryptedText.DecryptKey(key, vaultKey);

            try
            {
                if (GetText(source, "data") is { } data && data.Contains("format_version", StringComparison.Ordinal))
                {
                    _root = DecryptTogether(data, _itemKey ?? vaultKey);
                    _isPlain = true;
                    _values = _root.TryGetProperty("typeData", out var typeData) ? typeData : default;
                }
                else
                {
                    _root = source;
                    _values = source.TryGetProperty(layout.Property, out var values) ? values : default;
                }
            }
            catch
            {
                _itemKey?.Dispose();
                throw;
            }
        }

        /// <summary>
        ///     Clears the item's own key.
        /// </summary>
        public void Dispose() => _itemKey?.Dispose();

        #endregion

        #region Public Methods

        #region DecryptFile

        /// <summary>
        ///     Decrypts the content of a file.
        /// </summary>
        /// <param name="id">The id of the file.</param>
        /// <param name="data">The encrypted file.</param>
        /// <returns>The content.</returns>
        public byte[] DecryptFile(string id, byte[] data)
        {
            var file = GetArray(_source, "attachments").FirstOrDefault(entry => GetText(entry, "id") == id);
            if (file.ValueKind != JsonValueKind.Object) throw new CryptographicException("The file does not belong to the item.");

            // Very old files have no key of their own and use the key of the user or organization.
            if (GetText(file, "key") is not { Length: > 0 } wrappedKey) return EncryptedText.DecryptFile(data, _vaultKey);

            using var key = EncryptedText.DecryptKey(wrappedKey, _itemKey ?? _vaultKey);
            return EncryptedText.DecryptFile(data, key);
        }

        #endregion

        #region GetFields

        /// <summary>
        ///     Lists the fields that have a value.
        /// </summary>
        /// <returns>The fields.</returns>
        public IReadOnlyList<VaultField> GetFields()
        {
            var fields = Layouts[_type].Fields.Where(field => GetText(_values, field.Key) is { Length: > 0 }).Select(field => new VaultField(field.Key, field.Label, field.IsSecret)).ToList();
            for (var index = 0; index < GetWebsites().Count; index++) fields.Add(new VaultField(VaultField.Website + index, "Website", false));

            var custom = GetArray(_root, "fields");
            for (var index = 0; index < custom.Count; index++)
            {
                // 0 is text, 1 hidden, 2 yes/no, 3 a link to another field
                var kind = custom[index].TryGetProperty("type", out var type) && type.TryGetInt32(out var number) ? number : 1;
                if (kind == 3 || GetText(custom[index], "value") is not { Length: > 0 }) continue;
                fields.Add(new VaultField(CustomField + index, TryDecode(GetText(custom[index], "name")) is { Length: > 0 } name ? name : "Custom field", kind is not (0 or 2)));
            }

            if (GetText(_root, VaultField.Notes) is { Length: > 0 }) fields.Add(new VaultField(VaultField.Notes, "Notes", true));
            return fields;
        }

        #endregion

        #region GetFiles

        /// <summary>
        ///     Lists the files. Their names are encrypted on their own in both formats.
        /// </summary>
        /// <returns>The files.</returns>
        public IReadOnlyList<VaultFile> GetFiles()
        {
            var files = new List<VaultFile>();
            foreach (var entry in GetArray(_source, "attachments"))
            {
                if (GetText(entry, "id") is not { Length: > 0 } id) continue;

                try
                {
                    files.Add(new VaultFile(id, EncryptedText.DecryptText(GetText(entry, "fileName") ?? string.Empty, _itemKey ?? _vaultKey), GetText(entry, "sizeName") ?? string.Empty));
                }
                catch (Exception exception) when (exception is CryptographicException or FormatException)
                {
                    files.Add(new VaultFile(id, "Unnamed file", GetText(entry, "sizeName") ?? string.Empty));
                }
            }

            return files;
        }

        #endregion

        #region GetName

        /// <summary>
        ///     Reads the name.
        /// </summary>
        /// <returns>The name.</returns>
        public string GetName() => Decode(GetText(_root, "name")) ?? string.Empty;

        #endregion

        #region GetWebsites

        /// <summary>
        ///     Reads the addresses of a login.
        /// </summary>
        /// <returns>The addresses.</returns>
        public IReadOnlyList<string> GetWebsites() => GetArray(_values, "uris").Select(uri => TryDecode(GetText(uri, "uri"))).OfType<string>().Where(uri => uri.Length > 0).ToList();

        #endregion

        #region Read

        /// <summary>
        ///     Reads a value.
        /// </summary>
        /// <param name="key">The key of the field.</param>
        /// <returns>The value, or null.</returns>
        public string? Read(string key)
        {
            if (key == VaultField.Notes) return Decode(GetText(_root, key));
            if (key.StartsWith(VaultField.Website, StringComparison.Ordinal)) return GetWebsites()[int.Parse(key[VaultField.Website.Length..])];
            if (key.StartsWith(CustomField, StringComparison.Ordinal)) return Decode(GetText(GetArray(_root, "fields")[int.Parse(key[CustomField.Length..])], "value"));
            return Decode(GetText(_values, key));
        }

        #endregion

        #region GetNotes

        /// <summary>
        ///     Reads the notes for searching.
        /// </summary>
        /// <returns>The notes, or null if there are none or they cannot be read.</returns>
        public string? GetNotes() => TryDecode(GetText(_root, VaultField.Notes));

        #endregion

        #region TryRead

        /// <summary>
        ///     Reads a value of the item's kind, for values the item is still useful without.
        /// </summary>
        /// <param name="key">The key of the field.</param>
        /// <returns>The value, or null if there is none or it cannot be read.</returns>
        public string? TryRead(string key) => TryDecode(GetText(_values, key));

        #endregion

        #endregion

        #region Private Methods

        #region Decode

        /// <summary>
        ///     Returns a value, decrypted if needed.
        /// </summary>
        /// <param name="value">The stored value.</param>
        /// <returns>The value.</returns>
        private string? Decode(string? value) => value is null || _isPlain ? value : EncryptedText.DecryptText(value, _itemKey ?? _vaultKey);

        #endregion

        #region DecryptTogether

        /// <summary>
        ///     Decrypts an item whose values are encrypted together.
        /// </summary>
        /// <param name="data">The stored data.</param>
        /// <param name="key">The key.</param>
        /// <returns>The content.</returns>
        private static JsonElement DecryptTogether(string data, SymmetricKey key)
        {
            using var document = JsonDocument.Parse(data);
            var root = document.RootElement;
            if (root.GetProperty("format_version").GetInt32() != 1) throw new CryptographicException("The item format is not supported.");

            using var contentKey = EncryptedText.DecryptKey(GetText(root, "wrapped_cek")!, key);
            var (content, _) = CoseMessage.Decrypt(Convert.FromBase64String(GetText(root, "envelope")!), contentKey, true);
            var value = JsonSerializer.SerializeToElement(ReadValue(new CborReader(content, CborConformanceMode.Lax), 0));
            CryptographicOperations.ZeroMemory(content);
            return value.GetProperty("content");
        }

        #endregion

        #region GetArray

        /// <summary>
        ///     Reads a list.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property.</param>
        /// <returns>The entries, empty if there is no list.</returns>
        private static IReadOnlyList<JsonElement> GetArray(JsonElement element, string name) =>
            element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToList() : [];

        #endregion

        #region GetText

        /// <summary>
        ///     Reads a text.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property.</param>
        /// <returns>The text, or null.</returns>
        private static string? GetText(JsonElement element, string name) =>
            element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        #endregion

        #region ReadValue

        /// <summary>
        ///     Reads any CBOR value that has a JSON counterpart.
        /// </summary>
        /// <param name="reader">The reader.</param>
        /// <param name="depth">How deep the value is nested.</param>
        /// <returns>The value.</returns>
        internal static object? ReadValue(CborReader reader, int depth)
        {
            if (depth > MaxDepth) throw new CryptographicException("The item is nested too deeply.");

            switch (reader.PeekState())
            {
                case CborReaderState.StartMap:
                    var map = new Dictionary<string, object?>();
                    reader.ReadStartMap();
                    while (reader.PeekState() != CborReaderState.EndMap) map[reader.ReadTextString()] = ReadValue(reader, depth + 1);
                    reader.ReadEndMap();
                    return map;
                case CborReaderState.StartArray:
                    var list = new List<object?>();
                    reader.ReadStartArray();
                    while (reader.PeekState() != CborReaderState.EndArray) list.Add(ReadValue(reader, depth + 1));
                    reader.ReadEndArray();
                    return list;
                case CborReaderState.TextString: return reader.ReadTextString();
                case CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger: return reader.ReadInt64();
                case CborReaderState.Boolean: return reader.ReadBoolean();
                default:
                    reader.SkipValue();
                    return null;
            }
        }

        #endregion

        #region TryDecode

        /// <summary>
        ///     Returns a value, decrypted if needed. One damaged value must not make the others unusable.
        /// </summary>
        /// <param name="value">The stored value.</param>
        /// <returns>The value, or null if it cannot be read.</returns>
        private string? TryDecode(string? value)
        {
            try
            {
                return Decode(value);
            }
            catch (Exception exception) when (exception is CryptographicException or FormatException)
            {
                return null;
            }
        }

        #endregion

        #endregion
    }
}
