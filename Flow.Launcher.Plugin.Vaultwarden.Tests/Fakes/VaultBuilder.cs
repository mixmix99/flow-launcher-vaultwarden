using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes
{
    /// <summary>
    ///     Builds a synthetic vault in the classic format, as a server would send it.
    /// </summary>
    public sealed class VaultBuilder
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The email address of the synthetic user.
        /// </summary>
        public const string Email = "user@example.com";

        /// <summary>
        ///     The password of the synthetic user.
        /// </summary>
        public const string Password = "master-password-plain";

        #endregion

        #region Public Properties

        /// <summary>
        ///     The items.
        /// </summary>
        public List<object> Items { get; } = [];

        /// <summary>
        ///     The own key of the last added item.
        /// </summary>
        public byte[] LastItemKey { get; private set; } = [];

        /// <summary>
        ///     The random key of the organization.
        /// </summary>
        public byte[] OrganizationKey { get; } = RandomNumberGenerator.GetBytes(64);

        /// <summary>
        ///     The random key of the user.
        /// </summary>
        public byte[] UserKey { get; } = RandomNumberGenerator.GetBytes(64);

        #endregion

        #region Public Methods

        #region AddLogin

        /// <summary>
        ///     Adds a login.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <param name="userName">The user name.</param>
        /// <param name="password">The password.</param>
        /// <param name="inOrganization">Whether it belongs to the organization.</param>
        /// <param name="reprompt">Whether it needs the master password again.</param>
        /// <param name="viewPassword">Whether the organization lets the user see the password.</param>
        /// <param name="deleted">Whether it is in the trash.</param>
        /// <param name="note">The notes.</param>
        /// <param name="website">The website.</param>
        /// <param name="files">The files as the server sends them.</param>
        /// <returns>This builder.</returns>
        public VaultBuilder AddLogin(string name, string userName, string password, bool inOrganization = false, bool reprompt = false, bool viewPassword = true, bool deleted = false, string note = "note-plain", string website = "https://site.example.com", object[]? files = null)
        {
            var vaultKey = inOrganization ? OrganizationKey : UserKey;
            var itemKey = LastItemKey = RandomNumberGenerator.GetBytes(64);
            string E(string text) => Encrypt(Encoding.UTF8.GetBytes(text), itemKey);
            Items.Add(new
            {
                id = Guid.NewGuid(), type = 1, name = E(name), notes = E(note), key = Encrypt(itemKey, vaultKey), organizationId = inOrganization ? "org-1" : null, reprompt = reprompt ? 1 : 0, viewPassword,
                deletedDate = deleted ? "2026-01-01T00:00:00Z" : null,
                login = new { username = E(userName), password = E(password), totp = E("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), uris = new[] { new { uri = E(website) } } },
                attachments = files,
                fields = new[] { new { type = 1, name = E("Hidden field"), value = E("custom-plain") }, new { type = 0, name = E("Text field"), value = E("text-plain") } }
            });
            return this;
        }

        #endregion

        #region Build

        /// <summary>
        ///     Builds the answer of the sync endpoint.
        /// </summary>
        /// <param name="password">The master password.</param>
        /// <returns>The JSON.</returns>
        public string Build(string password = Password)
        {
            using var rsa = RSA.Create(2048);
            var masterKey = MasterKey.Derive(Encoding.UTF8.GetBytes(password), Email, new KdfSettings(KdfType.Pbkdf2Sha256, 5000));
            var wrapped = Encrypt(UserKey, Stretch(masterKey));
            return JsonSerializer.Serialize(new
            {
                profile = new
                {
                    key = wrapped, privateKey = Encrypt(rsa.ExportPkcs8PrivateKey(), UserKey),
                    organizations = new[] { new { id = "org-1", name = "organization-plain", key = "4." + Convert.ToBase64String(rsa.Encrypt(OrganizationKey, RSAEncryptionPadding.OaepSHA1)) } }
                },
                ciphers = Items,
                userDecryption = new { masterPasswordUnlock = new { kdf = new { kdfType = 0, iterations = 5000, memory = (int?)null, parallelism = (int?)null }, masterKeyWrappedUserKey = wrapped, salt = Email } }
            });
        }

        #endregion

        #region Encrypt

        /// <summary>
        ///     Encrypts in the classic format (AES-256-CBC with HMAC-SHA256).
        /// </summary>
        /// <param name="data">The data.</param>
        /// <param name="key">The key of 64 bytes.</param>
        /// <returns>The encrypted text.</returns>
        public static string Encrypt(byte[] data, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key[..32];
            var iv = RandomNumberGenerator.GetBytes(16);
            var encrypted = aes.EncryptCbc(data, iv);
            byte[] authenticated = [.. iv, .. encrypted];
            return $"2.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(encrypted)}|{Convert.ToBase64String(HMACSHA256.HashData(key[32..], authenticated))}";
        }

        #endregion

        #region EncryptFile

        /// <summary>
        ///     Encrypts the content of a file in the classic format.
        /// </summary>
        /// <param name="data">The content.</param>
        /// <param name="key">The key of 64 bytes.</param>
        /// <returns>The encrypted file.</returns>
        public static byte[] EncryptFile(byte[] data, byte[] key)
        {
            var parts = Encrypt(data, key)[2..].Split('|').Select(Convert.FromBase64String).ToArray();
            return [2, .. parts[0], .. parts[2], .. parts[1]];
        }

        #endregion

        #region Stretch

        /// <summary>
        ///     Stretches a master key to 64 bytes.
        /// </summary>
        /// <param name="masterKey">The master key.</param>
        /// <returns>The key.</returns>
        public static byte[] Stretch(byte[] masterKey) => [.. HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, "enc"u8.ToArray()), .. HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, "mac"u8.ToArray())];

        #endregion

        #endregion
    }
}
