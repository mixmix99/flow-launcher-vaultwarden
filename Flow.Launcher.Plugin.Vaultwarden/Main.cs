namespace Flow.Launcher.Plugin.Vaultwarden
{
    /// <summary>
    ///     The Vaultwarden plugin. This is the starting point only: it loads in Flow and states that no vault access exists yet.
    /// </summary>
    public class Main : IAsyncPlugin
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The icon of all rows.
        /// </summary>
        private const string IconPath = "Images\\icon.png";

        #endregion

        #region Public Methods

        #region InitAsync

        /// <summary>
        ///     Initializes the plugin. Nothing is loaded yet.
        /// </summary>
        /// <param name="context">The plugin context.</param>
        /// <returns>A completed task.</returns>
        public Task InitAsync(PluginInitContext context) => Task.CompletedTask;

        #endregion

        #region QueryAsync

        /// <summary>
        ///     Answers every query with a single status row.
        /// </summary>
        /// <param name="query">The query.</param>
        /// <param name="token">Cancelled when the user types on.</param>
        /// <returns>The status row.</returns>
        public Task<List<Result>> QueryAsync(Query query, CancellationToken token) =>
            Task.FromResult<List<Result>>([new Result { Title = "Vaultwarden is under development", SubTitle = "Vault access is not implemented yet", IcoPath = IconPath }]);

        #endregion

        #endregion
    }
}
