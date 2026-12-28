using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;

namespace Flow.Launcher.Plugin.Vaultwarden.Results
{
    /// <summary>
    ///     The icons of the menu rows, from the icon font that Flow brings along. They follow Flow's theme colors.
    /// </summary>
    internal static class MenuIcons
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The icon font of Flow.
        /// </summary>
        private const string Font = "/Resources/#Segoe Fluent Icons";

        /// <summary>
        ///     A lock, for all other secrets.
        /// </summary>
        private static readonly GlyphInfo Secret = new(Font, "\uE72E");

        /// <summary>
        ///     A tag, for all other visible values.
        /// </summary>
        private static readonly GlyphInfo Text = new(Font, "\uE8EC");

        /// <summary>
        ///     The icons of fields, by their key.
        /// </summary>
        private static readonly Dictionary<string, GlyphInfo> Fields = Create(
            ("\uE77B", [VaultField.UserName, "title", "firstName", "middleName", "lastName", "surname", "givenName", "cardholderName", "nameOnAccount"]),
            ("\uE8D7", [VaultField.Password, "privateKey", "publicKey"]),
            ("\uE916", [VaultField.OneTimeCode]),
            ("\uE70B", [VaultField.Notes]),
            ("\uE8C7", ["number", "brand", "accountNumber", "iban", "routingNumber", "branchNumber", "swiftCode", "accountType"]),
            ("\uE787", ["expMonth", "expYear", "dateOfBirth", "issueDate", "expirationDate"]),
            ("\uE715", ["email"]),
            ("\uE717", ["phone", "bankContactPhone"]),
            ("\uE707", ["address1", "address2", "address3", "city", "state", "postalCode", "country", "birthPlace", "nationality", "issuingCountry", "issuingState"]),
            ("\uE821", ["company", "bankName", "issuingAuthority"]),
            ("\uE779", ["ssn", "passportNumber", "licenseNumber", "nationalIdentificationNumber", "licenseClass", "passportType"]),
            ("\uE928", ["keyFingerprint", "fingerprint"]));

        /// <summary>
        ///     A download, for files.
        /// </summary>
        public static readonly GlyphInfo File = new(Font, "\uE896");

        /// <summary>
        ///     A globe, for opening a website.
        /// </summary>
        public static readonly GlyphInfo OpenWebsite = new(Font, "\uE774");

        /// <summary>
        ///     A link, for copying the address of a website.
        /// </summary>
        public static readonly GlyphInfo Website = new(Font, "\uE71B");

        #endregion

        #region Public Methods

        #region ForField

        /// <summary>
        ///     Returns the icon of a field. Fields without their own one show whether they are secret.
        /// </summary>
        /// <param name="field">The field.</param>
        /// <returns>The icon.</returns>
        public static GlyphInfo ForField(VaultField field) => field.IsWebsite ? Website : Fields.GetValueOrDefault(field.Key) ?? (field.IsSecret ? Secret : Text);

        #endregion

        #endregion

        #region Private Methods

        #region Create

        /// <summary>
        ///     Builds the list of icons.
        /// </summary>
        /// <param name="groups">Each icon with the keys of its fields.</param>
        /// <returns>The icons by key.</returns>
        private static Dictionary<string, GlyphInfo> Create(params (string Glyph, string[] Keys)[] groups) =>
            groups.SelectMany(group => group.Keys.Select(key => (key, new GlyphInfo(Font, group.Glyph)))).ToDictionary();

        #endregion

        #endregion
    }
}