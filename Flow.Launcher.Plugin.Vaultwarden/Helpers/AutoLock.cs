using Microsoft.Win32;

namespace Flow.Launcher.Plugin.Vaultwarden.Helpers
{
    /// <summary>
    ///     Locks the vaults when they were not used for a while, when Windows is locked and when the computer goes to sleep. Does
    ///     nothing if the user turned the automatic lock off.
    /// </summary>
    internal sealed class AutoLock : IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     How often the time without use is checked.
        /// </summary>
        private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(10);

        #endregion

        #region Private Fields

        /// <summary>
        ///     Returns the time without use after which the vaults are locked, or null for never.
        /// </summary>
        private readonly Func<TimeSpan?> _getLimit;

        /// <summary>
        ///     When the vaults were used last, in milliseconds since the start of Windows.
        /// </summary>
        private long _lastUse = Environment.TickCount64;

        /// <summary>
        ///     Locks the vaults.
        /// </summary>
        private readonly Action _lock;

        /// <summary>
        ///     Checks the time without use.
        /// </summary>
        private readonly Timer _timer;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Starts watching.
        /// </summary>
        /// <param name="getLimit">Returns the time without use after which the vaults are locked, or null for never.</param>
        /// <param name="lockVaults">Locks the vaults.</param>
        public AutoLock(Func<TimeSpan?> getLimit, Action lockVaults)
        {
            _getLimit = getLimit;
            _lock = lockVaults;
            _timer = new Timer(_ => Check(Environment.TickCount64), null, CheckInterval, CheckInterval);
            SystemEvents.SessionSwitch += OnSessionSwitch;
            SystemEvents.PowerModeChanged += OnPowerModeChanged;
        }

        /// <summary>
        ///     Stops watching.
        /// </summary>
        public void Dispose()
        {
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            SystemEvents.PowerModeChanged -= OnPowerModeChanged;
            _timer.Dispose();
        }

        #endregion

        #region Public Methods

        #region Check

        /// <summary>
        ///     Locks if the vaults were not used for too long.
        /// </summary>
        /// <param name="now">The time in milliseconds since the start of Windows.</param>
        public void Check(long now)
        {
            if (_getLimit() is not { } limit || now - Interlocked.Read(ref _lastUse) < limit.TotalMilliseconds) return;

            Touch();
            _lock();
        }

        #endregion

        #region LockWhenAway

        /// <summary>
        ///     Locks because the user leaves the computer.
        /// </summary>
        public void LockWhenAway()
        {
            if (_getLimit() is not null) _lock();
        }

        #endregion

        #region Touch

        /// <summary>
        ///     Notes that the vaults were used.
        /// </summary>
        public void Touch() => Interlocked.Exchange(ref _lastUse, Environment.TickCount64);

        #endregion

        #endregion

        #region Event handlers

        /// <summary>
        ///     Locks before the computer goes to sleep.
        /// </summary>
        /// <param name="sender">The sender.</param>
        /// <param name="e">The event arguments.</param>
        private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend) LockWhenAway();
        }

        /// <summary>
        ///     Locks when Windows is locked or the user is switched.
        /// </summary>
        /// <param name="sender">The sender.</param>
        /// <param name="e">The event arguments.</param>
        private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
        {
            if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff or SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.RemoteDisconnect) LockWhenAway();
        }

        #endregion
    }
}
