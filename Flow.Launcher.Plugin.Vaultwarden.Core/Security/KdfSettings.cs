namespace Flow.Launcher.Plugin.Vaultwarden.Core.Security
{
    /// <summary>
    ///     How the master key of an account is derived, as told by the server.
    /// </summary>
    /// <param name="Type">The algorithm.</param>
    /// <param name="Iterations">The number of iterations.</param>
    /// <param name="MemoryMib">The memory in MiB, only for Argon2id.</param>
    /// <param name="Parallelism">The number of lanes, only for Argon2id.</param>
    public sealed record KdfSettings(KdfType Type, int Iterations, int? MemoryMib = null, int? Parallelism = null)
    {
        #region Public Methods

        #region IsAcceptable

        /// <summary>
        ///     Tells whether the values are safe to use. Too low values would let a manipulated server collect hashes that are easy
        ///     to guess, and too high values would freeze the computer.
        /// </summary>
        /// <returns>True if the values are within the accepted limits.</returns>
        public bool IsAcceptable() => Type switch
        {
            KdfType.Pbkdf2Sha256 => Iterations is >= 5_000 and <= 10_000_000,
            KdfType.Argon2Id => Iterations is >= 2 and <= 20 && MemoryMib is >= 16 and <= 1_024 && Parallelism is >= 1 and <= 16,
            _ => false
        };

        #endregion

        #endregion
    }
}
