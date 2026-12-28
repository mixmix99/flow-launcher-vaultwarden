using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     What has to be known before a cached vault can be unlocked. Only stored protected with DPAPI.
    /// </summary>
    internal sealed class CacheHeader
    {
        #region Public Properties

        /// <summary>
        ///     The local id of the account the file belongs to.
        /// </summary>
        public Guid AccountId { get; init; }

        /// <summary>
        ///     The random part of the key of the content. New for every file.
        /// </summary>
        public byte[] FileSecret { get; init; } = [];

        /// <summary>
        ///     How the master key is derived.
        /// </summary>
        public required KdfSettings Kdf { get; init; }

        /// <summary>
        ///     When the vault changed last, as told by the server.
        /// </summary>
        public long Revision { get; init; }

        /// <summary>
        ///     The salt of the derivation, normally the email address.
        /// </summary>
        public string Salt { get; init; } = string.Empty;

        /// <summary>
        ///     The server the content comes from.
        /// </summary>
        public required Uri Server { get; init; }

        /// <summary>
        ///     The user key, encrypted with the master key.
        /// </summary>
        public string WrappedUserKey { get; init; } = string.Empty;

        #endregion

        #region Public Methods

        #region FromSync

        /// <summary>
        ///     Reads the header from the answer of the sync endpoint.
        /// </summary>
        /// <param name="content">The answer.</param>
        /// <param name="accountId">The local id of the account.</param>
        /// <param name="server">The server.</param>
        /// <param name="revision">When the vault changed last.</param>
        /// <returns>The header, without a file secret.</returns>
        /// <exception cref="VaultException">Something is missing or not acceptable.</exception>
        public static CacheHeader FromSync(ReadOnlyMemory<byte> content, Guid accountId, Uri server, long revision)
        {
            try
            {
                using var document = JsonDocument.Parse(content);
                var unlock = document.RootElement.GetProperty("userDecryption").GetProperty("masterPasswordUnlock");
                var kdf = unlock.GetProperty("kdf");
                var header = new CacheHeader
                {
                    AccountId = accountId,
                    Server = server,
                    Revision = revision,
                    Salt = unlock.GetProperty("salt").GetString() ?? string.Empty,
                    WrappedUserKey = (unlock.TryGetProperty("masterKeyWrappedUserKey", out var wrapped) ? wrapped : unlock.GetProperty("masterKeyEncryptedUserKey")).GetString() ?? string.Empty,
                    Kdf = new KdfSettings((KdfType)kdf.GetProperty("kdfType").GetInt32(), kdf.GetProperty("iterations").GetInt32(), GetNumber(kdf, "memory"), GetNumber(kdf, "parallelism"))
                };
                if (header.Salt.Length > 0 && header.WrappedUserKey.Length > 0 && header.Kdf.IsAcceptable()) return header;
            }
            catch (Exception exception) when (exception is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
            {
                // The parser's message can quote the answer, so it is not passed on.
            }

            throw new VaultException(VaultError.UnexpectedAnswer);
        }

        #endregion

        #region UnwrapUserKey

        /// <summary>
        ///     Decrypts the user key.
        /// </summary>
        /// <param name="masterKey">The master key.</param>
        /// <returns>The user key.</returns>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The master key is wrong.</exception>
        public SymmetricKey UnwrapUserKey(byte[] masterKey)
        {
            using var key = SymmetricKey.FromMasterKey(masterKey);
            return EncryptedText.DecryptKey(WrappedUserKey, key);
        }

        #endregion

        #endregion

        #region Private Methods

        #region GetNumber

        /// <summary>
        ///     Reads an optional number.
        /// </summary>
        /// <param name="element">The object.</param>
        /// <param name="name">The property.</param>
        /// <returns>The number, or null.</returns>
        private static int? GetNumber(JsonElement element, string name) => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number ? value.GetInt32() : null;

        #endregion

        #endregion
    }
}
