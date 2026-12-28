using System.Runtime.InteropServices;
using System.Security;
using System.Text;

namespace Flow.Launcher.Plugin.Vaultwarden.Helpers
{
    /// <summary>
    ///     Reads a password box without creating a .NET string, which could not be cleared.
    /// </summary>
    internal static class PasswordReader
    {
        #region Public Methods

        #region ToUtf8

        /// <summary>
        ///     Copies a password as UTF-8.
        /// </summary>
        /// <param name="password">The password of a password box.</param>
        /// <returns>The bytes. The caller clears them after use.</returns>
        public static unsafe byte[] ToUtf8(SecureString password)
        {
            var pointer = Marshal.SecureStringToGlobalAllocUnicode(password);
            try
            {
                var characters = new ReadOnlySpan<char>((void*)pointer, password.Length);
                var bytes = new byte[Encoding.UTF8.GetByteCount(characters)];
                Encoding.UTF8.GetBytes(characters, bytes);
                return bytes;
            }
            finally
            {
                Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            }
        }

        #endregion

        #endregion
    }
}
