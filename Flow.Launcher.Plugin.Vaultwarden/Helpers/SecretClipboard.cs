using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace Flow.Launcher.Plugin.Vaultwarden.Helpers
{
    /// <summary>
    ///     Copies secrets so that Windows neither keeps them in the clipboard history nor sends them to other devices, and removes
    ///     them after a while. Must be used on the UI thread.
    /// </summary>
    internal sealed class SecretClipboard : IDisposable
    {
        #region Private Fields

        /// <summary>
        ///     The number of the clipboard content after the last copy, or 0. It changes when anything else is copied.
        /// </summary>
        private uint _sequence;

        /// <summary>
        ///     Removes the content after a while.
        /// </summary>
        private readonly DispatcherTimer _timer;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the helper.
        /// </summary>
        /// <param name="dispatcher">The UI thread.</param>
        public SecretClipboard(Dispatcher dispatcher)
        {
            _timer = new DispatcherTimer(DispatcherPriority.Normal, dispatcher);
            _timer.Tick += (_, _) => Clear();
            AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
        }

        /// <summary>
        ///     Removes a copied secret at once.
        /// </summary>
        public void Dispose()
        {
            AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
            Clear();
            _timer.Stop();
        }

        #endregion

        #region Public Methods

        #region Clear

        /// <summary>
        ///     Removes the copied secret, unless something else was copied since.
        /// </summary>
        public void Clear()
        {
            _timer.Stop();
            if (TryClear()) return;

            // Another program is using the clipboard. Try again soon.
            _timer.Interval = TimeSpan.FromSeconds(1);
            _timer.Start();
        }

        #endregion

        #region Copy

        /// <summary>
        ///     Copies a secret.
        /// </summary>
        /// <param name="text">The secret.</param>
        /// <param name="lifetime">After what time it is removed.</param>
        /// <exception cref="COMException">Another program blocks the clipboard.</exception>
        public void Copy(string text, TimeSpan lifetime)
        {
            var data = CreateData(text);
            try
            {
                Clipboard.SetDataObject(data, true);
            }
            catch (COMException) when (Clipboard.IsCurrent(data))
            {
                // The secret was placed and only the last step failed. It has to be removed like any other.
            }

            _sequence = GetClipboardSequenceNumber();
            _timer.Stop();
            _timer.Interval = lifetime;
            _timer.Start();
        }

        #endregion

        #region CreateData

        /// <summary>
        ///     Creates the clipboard content with the marks Windows and clipboard managers respect.
        /// </summary>
        /// <param name="text">The secret.</param>
        /// <returns>The content.</returns>
        public static DataObject CreateData(string text)
        {
            var data = new DataObject();
            data.SetText(text);
            data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]), false);
            data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[4]), false);
            data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[4]), false);
            return data;
        }

        #endregion

        #endregion

        #region Event handlers

        /// <summary>
        ///     Removes a copied secret when Flow ends without closing its plugins, as it does for a restart.
        /// </summary>
        /// <param name="sender">The sender.</param>
        /// <param name="e">The event arguments.</param>
        private void OnProcessExit(object? sender, EventArgs e) => TryClear();

        #endregion

        #region Private Methods

        #region CloseClipboard

        /// <summary>
        ///     Lets other programs use the clipboard again.
        /// </summary>
        /// <returns>True on success.</returns>
        [DllImport("user32.dll")]
        private static extern bool CloseClipboard();

        #endregion

        #region EmptyClipboard

        /// <summary>
        ///     Removes the content of the open clipboard.
        /// </summary>
        /// <returns>True on success.</returns>
        [DllImport("user32.dll")]
        private static extern bool EmptyClipboard();

        #endregion

        #region GetClipboardSequenceNumber

        /// <summary>
        ///     Returns the number of the current clipboard content.
        /// </summary>
        /// <returns>The number.</returns>
        [DllImport("user32.dll")]
        private static extern uint GetClipboardSequenceNumber();

        #endregion

        #region OpenClipboard

        /// <summary>
        ///     Opens the clipboard, so no other program can change it.
        /// </summary>
        /// <param name="owner">The window, or zero.</param>
        /// <returns>True on success.</returns>
        [DllImport("user32.dll")]
        private static extern bool OpenClipboard(IntPtr owner);

        #endregion

        #region TryClear

        /// <summary>
        ///     Removes the copied secret, unless something else was copied since. Works on any thread.
        /// </summary>
        /// <returns>False if another program is using the clipboard.</returns>
        private bool TryClear()
        {
            if (_sequence == 0 || _sequence != GetClipboardSequenceNumber()) return true;
            if (!OpenClipboard(IntPtr.Zero)) return false;

            try
            {
                if (_sequence == GetClipboardSequenceNumber()) EmptyClipboard();
                _sequence = 0;
                return true;
            }
            finally
            {
                CloseClipboard();
            }
        }

        #endregion

        #endregion
    }
}
