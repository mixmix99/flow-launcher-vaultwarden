using System.Text.Json;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     Where a search text was found in an item.
    /// </summary>
    public enum VaultMatch
    {
        /// <summary>
        ///     Not at all.
        /// </summary>
        None,

        /// <summary>
        ///     Only with the help of the notes.
        /// </summary>
        Notes,

        /// <summary>
        ///     In the name, user name, websites or organization.
        /// </summary>
        Details
    }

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
        ///     The notes for searching, or null. Not available if the item requires the master password again.
        /// </summary>
        internal string? Notes { get; init; }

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

        #region Public Methods

        #region Match

        /// <summary>
        ///     Looks for a search text. Every word has to appear somewhere, in any order. Notes are only searched from three
        ///     characters on, because shorter texts appear in almost all of them.
        /// </summary>
        /// <param name="search">The search text.</param>
        /// <returns>Where it was found.</returns>
        public VaultMatch Match(string search)
        {
            var words = search.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string?[] details = [Name, UserName, Organization, .. Websites];
            bool IsInDetails(string word) => details.Any(text => text?.Contains(word, StringComparison.CurrentCultureIgnoreCase) == true);

            if (words.Length == 0) return VaultMatch.None;
            if (words.All(IsInDetails)) return VaultMatch.Details;
            return search.Trim().Length >= 3 && Notes is { } notes && words.All(word => IsInDetails(word) || notes.Contains(word, StringComparison.CurrentCultureIgnoreCase)) ? VaultMatch.Notes : VaultMatch.None;
        }

        #endregion

        #endregion
    }
}
