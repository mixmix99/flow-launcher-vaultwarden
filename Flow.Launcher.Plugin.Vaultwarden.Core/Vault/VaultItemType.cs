namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     The kinds of vault items, with the numbers the server uses.
    /// </summary>
    public enum VaultItemType
    {
        /// <summary>
        ///     A login.
        /// </summary>
        Login = 1,

        /// <summary>
        ///     A secure note.
        /// </summary>
        SecureNote = 2,

        /// <summary>
        ///     A payment card.
        /// </summary>
        Card = 3,

        /// <summary>
        ///     An identity.
        /// </summary>
        Identity = 4,

        /// <summary>
        ///     An SSH key.
        /// </summary>
        SshKey = 5,

        /// <summary>
        ///     A bank account.
        /// </summary>
        BankAccount = 6,

        /// <summary>
        ///     A driver's license.
        /// </summary>
        DriversLicense = 7,

        /// <summary>
        ///     A passport.
        /// </summary>
        Passport = 8
    }
}
