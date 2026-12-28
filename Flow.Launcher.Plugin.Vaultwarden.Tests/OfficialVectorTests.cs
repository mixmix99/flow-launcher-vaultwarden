using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Decrypts Bitwarden's official test accounts. The files are not part of this repository because of their license, see
    ///     AGENTS.md. Skipped unless VAULTWARDEN_TEST_VECTORS points to a folder with them.
    /// </summary>
    public class OfficialVectorTests
    {
        #region Public Methods

        #region GetFiles

        /// <summary>
        ///     Lists the files.
        /// </summary>
        /// <returns>The files, or one empty entry.</returns>
        public static TheoryData<string> GetFiles()
        {
            var folder = Environment.GetEnvironmentVariable("VAULTWARDEN_TEST_VECTORS");
            return new TheoryData<string>(Directory.Exists(folder) ? Directory.GetFiles(folder, "*.json") : [string.Empty]);
        }

        #endregion

        #region Decrypt_OfficialAccount_MatchesAll

        /// <summary>
        ///     The login hash and all values of all items match.
        /// </summary>
        [Theory]
        [MemberData(nameof(GetFiles))]
        public void Decrypt_OfficialAccount_MatchesAll(string path)
        {
            if (path.Length == 0) return;

            var root = JsonDocument.Parse(File.ReadAllText(path)).RootElement;
            var method = root.GetProperty("unlockMethods").EnumerateArray().Select(entry => entry.TryGetProperty("masterPasswordUnlock", out var value) ? value : default).FirstOrDefault(value => value.ValueKind == JsonValueKind.Object);
            if (method.ValueKind != JsonValueKind.Object) return; // Accounts without a master password cannot be used here.

            var unlock = method.GetProperty("master_password_unlock");
            var password = Encoding.UTF8.GetBytes(method.GetProperty("password").GetString()!);
            var masterKey = MasterKey.Derive(password, unlock.GetProperty("salt").GetString()!, ReadKdf(unlock.GetProperty("kdf")));
            Assert.Equal(root.GetProperty("masterPasswordAuthenticationHash").GetString(), MasterKey.ComputeLoginHash(masterKey, password));

            using var stretched = SymmetricKey.FromMasterKey(masterKey);
            var state = root.GetProperty("account").GetProperty("accountCryptographicState").EnumerateObject().Single().Value;
            var organizations = root.GetProperty("account").TryGetProperty("organizationKeys", out var keys) && keys.ValueKind == JsonValueKind.Object ? keys.EnumerateObject().Select(entry => new { id = entry.Name, name = "Organization", key = entry.Value.GetString() }).ToArray() : [];
            var items = root.GetProperty("vault").GetProperty("ciphers").EnumerateArray().ToList();
            var sync = JsonSerializer.SerializeToUtf8Bytes(new { profile = new { privateKey = state.GetProperty("private_key").GetString(), organizations }, ciphers = items.Select(item => item.GetProperty("encrypted")) });
            using var vault = new OpenVault(sync, EncryptedText.DecryptKey(unlock.GetProperty("masterKeyWrappedUserKey").GetString()!, stretched));

            Assert.Equal(0, vault.UnreadableCount);
            Assert.Equal(items.Count, vault.Items.Count);
            foreach (var (item, expected) in vault.Items.Zip(items.Select(item => item.GetProperty("decrypted"))))
            {
                Assert.Equal(expected.GetProperty("name").GetString(), item.Name);
                var values = vault.GetFields(item).Where(field => field.Key != VaultField.OneTimeCode).ToDictionary(field => field.Key, field => vault.Read(item, field));
                Assert.Equal(expected.GetProperty("notes").GetString(), values.GetValueOrDefault(VaultField.Notes));
                Assert.Equal(expected.GetProperty("login").GetProperty("username").GetString(), values.GetValueOrDefault(VaultField.UserName));
                Assert.Equal(expected.GetProperty("login").GetProperty("password").GetString(), values.GetValueOrDefault(VaultField.Password));

                var expectedFiles = expected.TryGetProperty("attachments", out var attachments) && attachments.ValueKind == JsonValueKind.Array ? attachments.EnumerateArray().ToList() : [];
                var files = vault.GetFiles(item);
                Assert.Equal(expectedFiles.Select(file => file.GetProperty("fileName").GetString()), files.Select(file => file.Name));
                foreach (var (file, key) in files.Zip(expectedFiles.Select(file => file.GetProperty("key").GetString())))
                    if (key is not null) Assert.Equal("content"u8.ToArray(), vault.DecryptFile(item, file, VaultBuilder.EncryptFile("content"u8.ToArray(), Convert.FromBase64String(key))));
            }
        }

        #endregion

        #endregion

        #region Private Methods

        #region ReadKdf

        /// <summary>
        ///     Reads the derivation settings.
        /// </summary>
        /// <param name="kdf">The settings in the file.</param>
        /// <returns>The settings.</returns>
        private static KdfSettings ReadKdf(JsonElement kdf)
        {
            var entry = kdf.EnumerateObject().Single();
            int Get(string name) => entry.Value.GetProperty(name).GetInt32();
            return entry.Name.StartsWith("a", StringComparison.OrdinalIgnoreCase) ? new KdfSettings(KdfType.Argon2Id, Get("iterations"), Get("memory"), Get("parallelism")) : new KdfSettings(KdfType.Pbkdf2Sha256, Get("iterations"));
        }

        #endregion

        #endregion
    }
}
