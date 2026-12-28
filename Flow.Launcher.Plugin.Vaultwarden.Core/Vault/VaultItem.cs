using System.Text.Json;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     An item with only the values needed for searching. Everything else stays encrypted until it is asked for.
    /// </summary>
    public sealed class VaultItem
    {
        #region Public Properties

        /// <summary>
        ///     Whether the organization hides the secrets of this item from the user.
        /// </summary>
        public bool HidesSecrets { get; internal init; }

        /// <summary>
        ///     The id.
        /// </summary>
        public string Id { get; internal init; } = string.Empty;

        /// <summary>
        ///     The name.
        /// </summary>
        public string Name { get; internal init; } = string.Empty;

        /// <summary>
        ///     The name of the organization the item belongs to, or null.
        /// </summary>
        public string? Organization { get; internal init; }

        /// <summary>
        ///     Whether the master password has to be entered again before a secret is used.
        /// </summary>
        public bool RequiresPassword { get; internal init; }

        /// <summary>
        ///     The kind.
        /// </summary>
        public VaultItemType Type { get; internal init; }

        /// <summary>
        ///     The user name of a login, or null.
        /// </summary>
        public string? UserName { get; internal init; }

        /// <summary>
        ///     The addresses of a login.
        /// </summary>
        public IReadOnlyList<string> Websites { get; internal init; } = [];

        /// <summary>
        ///     The item as sent by the server, still encrypted.
        /// </summary>
        internal JsonElement Source { get; init; }

        #endregion
    }
}
