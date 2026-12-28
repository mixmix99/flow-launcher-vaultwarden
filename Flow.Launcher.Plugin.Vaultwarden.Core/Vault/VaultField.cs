namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     A field of an item, without its value.
    /// </summary>
    /// <param name="Key">The key to read the value with.</param>
    /// <param name="Label">The display name.</param>
    /// <param name="IsSecret">Whether the value must not be shown and may need the master password again.</param>
    public sealed record VaultField(string Key, string Label, bool IsSecret)
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The key of the notes.
        /// </summary>
        public const string Notes = "notes";

        /// <summary>
        ///     The key of a login's one-time code.
        /// </summary>
        public const string OneTimeCode = "totp";

        /// <summary>
        ///     The key of a login's password.
        /// </summary>
        public const string Password = "password";

        /// <summary>
        ///     The key of a login's user name.
        /// </summary>
        public const string UserName = "username";

        /// <summary>
        ///     The start of the keys of websites, followed by their position.
        /// </summary>
        internal const string Website = "uri:";

        #endregion

        #region Public Properties

        /// <summary>
        ///     Whether the value is the address of a website.
        /// </summary>
        public bool IsWebsite => Key.StartsWith(Website, StringComparison.Ordinal);

        #endregion
    }
}
