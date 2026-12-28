namespace Flow.Launcher.Plugin.Vaultwarden.Core.Accounts
{
    /// <summary>
    ///     A configured account. Only stored as a whole and protected, see <see cref="AccountStore" />. The master password is not part
    ///     of it on purpose.
    /// </summary>
    public sealed class VaultAccount
    {
        #region Public Properties

        /// <summary>
        ///     The id this installation shows to the server. Stable, so the server does not see a new device at each sign-in.
        /// </summary>
        public Guid DeviceId { get; init; } = Guid.NewGuid();

        /// <summary>
        ///     The email address.
        /// </summary>
        public string Email { get; init; } = string.Empty;

        /// <summary>
        ///     The local id.
        /// </summary>
        public Guid Id { get; init; } = Guid.NewGuid();

        /// <summary>
        ///     The display name.
        /// </summary>
        public string Name { get; init; } = string.Empty;

        /// <summary>
        ///     The token of the session.
        /// </summary>
        public string RefreshToken { get; init; } = string.Empty;

        /// <summary>
        ///     The base address of the server.
        /// </summary>
        public Uri Server { get; init; } = null!;

        #endregion

        #region Public Methods

        #region WithToken

        /// <summary>
        ///     Copies the account with another session token.
        /// </summary>
        /// <param name="refreshToken">The token. Empty means that a new sign-in is needed.</param>
        /// <returns>The copy.</returns>
        public VaultAccount WithToken(string refreshToken) => new() { Id = Id, DeviceId = DeviceId, Name = Name, Server = Server, Email = Email, RefreshToken = refreshToken };

        #endregion

        #endregion
    }
}
