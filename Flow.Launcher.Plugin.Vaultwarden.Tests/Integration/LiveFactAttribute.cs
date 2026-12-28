namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Integration
{
    /// <summary>
    ///     A test against a disposable Vaultwarden on this computer. Skipped unless both variables point to one, see AGENTS.md.
    /// </summary>
    public sealed class LiveFactAttribute : FactAttribute
    {
        #region Public Properties

        /// <summary>
        ///     The address of the mail catcher (Mailpit).
        /// </summary>
        public static Uri? Mail { get; } = ReadLocalAddress("VAULTWARDEN_TEST_MAIL_URL");

        /// <summary>
        ///     The address of the server.
        /// </summary>
        public static Uri? Server { get; } = ReadLocalAddress("VAULTWARDEN_TEST_URL");

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Skips the test if there is no test server.
        /// </summary>
        public LiveFactAttribute()
        {
            if (Server is null || Mail is null) Skip = "Needs a local test server (VAULTWARDEN_TEST_URL, VAULTWARDEN_TEST_MAIL_URL).";
        }

        #endregion

        #region Private Methods

        #region ReadLocalAddress

        /// <summary>
        ///     Reads an address. Only this computer is accepted, so tests never create accounts on a real server.
        /// </summary>
        /// <param name="variable">The environment variable.</param>
        /// <returns>The address, or null.</returns>
        private static Uri? ReadLocalAddress(string variable) =>
            Uri.TryCreate(Environment.GetEnvironmentVariable(variable), UriKind.Absolute, out var address) && address.IsLoopback ? address : null;

        #endregion

        #endregion
    }
}
