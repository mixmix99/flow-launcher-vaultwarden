namespace Flow.Launcher.Plugin.Vaultwarden.Core.Vault
{
    /// <summary>
    ///     A file attached to an item. Its content stays on the server until it is saved.
    /// </summary>
    /// <param name="Id">The id.</param>
    /// <param name="Name">The name.</param>
    /// <param name="Size">The readable size, or an empty text.</param>
    public sealed record VaultFile(string Id, string Name, string Size);
}