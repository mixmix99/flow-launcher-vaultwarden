namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     The key derivation algorithms, with the numbers the server uses.
    /// </summary>
    public enum KdfType
    {
        /// <summary>
        ///     PBKDF2 with HMAC-SHA256.
        /// </summary>
        Pbkdf2Sha256 = 0,

        /// <summary>
        ///     Argon2id, version 1.3.
        /// </summary>
        Argon2Id = 1
    }
}
