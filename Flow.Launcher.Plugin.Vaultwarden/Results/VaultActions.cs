using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Threading;
using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Helpers;
using Flow.Launcher.Plugin.Vaultwarden.Model;
using Flow.Launcher.Plugin.Vaultwarden.View;
using Flow.Launcher.Plugin.Vaultwarden.ViewModel;
using Microsoft.Win32;

namespace Flow.Launcher.Plugin.Vaultwarden.Results
{
    /// <summary>
    ///     What the rows do: unlock, copy, open, synchronize. Messages never contain names or values of items.
    /// </summary>
    internal sealed class VaultActions : IDisposable
    {
        #region Constants + Static Fields

        /// <summary>
        ///     How long a synchronized vault counts as current.
        /// </summary>
        private static readonly TimeSpan SyncInterval = TimeSpan.FromMinutes(10);

        #endregion

        #region Private Fields

        /// <summary>
        ///     The Flow API.
        /// </summary>
        private readonly IPublicAPI _api;

        /// <summary>
        ///     The clipboard.
        /// </summary>
        private readonly SecretClipboard _clipboard;

        /// <summary>
        ///     The UI thread.
        /// </summary>
        private readonly Dispatcher _dispatcher;

        /// <summary>
        ///     When each account was last synchronized, in milliseconds since the start of Windows.
        /// </summary>
        private readonly Dictionary<Guid, long> _lastSync = [];

        /// <summary>
        ///     The settings.
        /// </summary>
        private readonly Settings _settings;

        /// <summary>
        ///     The accounts.
        /// </summary>
        private readonly AccountStore _store;

        /// <summary>
        ///     The vaults.
        /// </summary>
        private readonly VaultService _vaults;

        #endregion

        #region Constructors + Dispose

        /// <summary>
        ///     Creates the actions.
        /// </summary>
        /// <param name="api">The Flow API.</param>
        /// <param name="settings">The settings.</param>
        /// <param name="store">The accounts.</param>
        /// <param name="vaults">The vaults.</param>
        /// <param name="dispatcher">The UI thread.</param>
        public VaultActions(IPublicAPI api, Settings settings, AccountStore store, VaultService vaults, Dispatcher dispatcher)
        {
            _api = api;
            _settings = settings;
            _store = store;
            _vaults = vaults;
            _dispatcher = dispatcher;
            _clipboard = new SecretClipboard(dispatcher);
        }

        /// <summary>
        ///     Removes a copied secret.
        /// </summary>
        public void Dispose() => _dispatcher.Invoke(_clipboard.Dispose);

        #endregion

        #region Public Methods

        #region CleanFileName

        /// <summary>
        ///     Removes everything from a file name that could lead to another folder or is not allowed.
        /// </summary>
        /// <param name="name">The name from the vault.</param>
        /// <returns>The safe name.</returns>
        public static string CleanFileName(string name)
        {
            var clean = string.Concat(name.Select(character => Path.GetInvalidFileNameChars().Contains(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format ? '_' : character)).Trim(' ', '.');
            return clean.Length > 0 ? clean : "file";
        }

        #endregion

        #region Copy

        /// <summary>
        ///     Copies a value. Asks for the master password first if the item requires it.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="item">The item.</param>
        /// <param name="field">The field.</param>
        public void Copy(VaultAccount account, VaultItem item, VaultField field) => _dispatcher.BeginInvoke(() =>
        {
            if (item.RequiresPassword && field.IsSecret && !Confirm(account)) return;

            try
            {
                if (_vaults.Find(account.Id) is not { } vault) return;
                _clipboard.Copy(vault.Read(item, field), _settings.GetClipboardTime());
            }
            catch (COMException)
            {
                _api.ShowMsgError("Vaultwarden", "Another program blocks the clipboard. Try again.");
            }
            catch (FormatException)
            {
                _api.ShowMsgError("Vaultwarden", "This kind of one-time code is not supported.");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                _api.ShowMsgError("Vaultwarden", "The value cannot be read. The vault may have been locked.");
            }
        });

        #endregion

        #region OpenWebsite

        /// <summary>
        ///     Opens a website. Other kinds of addresses are ignored, because they could start programs.
        /// </summary>
        /// <param name="address">The address.</param>
        public void OpenWebsite(string address)
        {
            if (IsWebsite(address, out var uri)) _api.OpenUrl(uri);
        }

        #endregion

        #region IsWebsite

        /// <summary>
        ///     Tells whether an address is a website.
        /// </summary>
        /// <param name="address">The address.</param>
        /// <param name="uri">The complete address.</param>
        /// <returns>True if it can be opened in the browser.</returns>
        public static bool IsWebsite(string address, out Uri uri) =>
            Uri.TryCreate(address.Contains("://", StringComparison.Ordinal) ? address : "https://" + address, UriKind.Absolute, out uri!) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);

        #endregion

        #region SaveFile

        /// <summary>
        ///     Asks where to save a file, then loads and decrypts it. Asks for the master password first if the item requires it.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="item">The item.</param>
        /// <param name="file">The file.</param>
        public void SaveFile(VaultAccount account, VaultItem item, VaultFile file) => _dispatcher.BeginInvoke(async () =>
        {
            byte[]? content = null;
            try
            {
                if (item.RequiresPassword && !Confirm(account)) return;

                var dialog = new SaveFileDialog { FileName = CleanFileName(file.Name), Title = "Save the decrypted file", Filter = "All files|*.*" };
                if (dialog.ShowDialog() != true) return;

                content = await _vaults.LoadFileAsync(account, item, file, CancellationToken.None);
                await File.WriteAllBytesAsync(dialog.FileName, content);
                _api.ShowMsg("Vaultwarden", "The file was saved. It is not encrypted any more.");
            }
            catch (VaultException exception)
            {
                _api.ShowMsgError("Vaultwarden", exception.ToUserText());
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                _api.ShowMsgError("Vaultwarden", "The file cannot be written there.");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                _api.ShowMsgError("Vaultwarden", "The file cannot be read. The vault may have been locked.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(content);
            }
        });

        #endregion

        #region SignIn

        /// <summary>
        ///     Opens the sign-in window for an account whose session has ended.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="query">The query to return to.</param>
        public void SignIn(VaultAccount account, string query) => _dispatcher.BeginInvoke(() =>
        {
            if (new SignInWindow(new SignInViewModel(_store, account, null, _vaults)).ShowDialog() == true) ReturnTo(query);
        });

        #endregion

        #region Sync

        /// <summary>
        ///     Synchronizes the unlocked vaults and reports problems.
        /// </summary>
        /// <param name="accounts">The accounts.</param>
        /// <param name="query">The query to return to.</param>
        public async Task SyncAsync(IReadOnlyList<VaultAccount> accounts, string query)
        {
            foreach (var account in accounts)
            {
                try
                {
                    await _vaults.SyncAsync(account, CancellationToken.None);
                    NoteSync(account);
                }
                catch (VaultException exception)
                {
                    _api.ShowMsgError(account.Name, exception.ToUserText());
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    _api.ShowMsgError(account.Name, "The vault could not be synchronized or stored.");
                }
            }

            ReturnTo(query);
        }

        #endregion

        #region SyncIfOld

        /// <summary>
        ///     Synchronizes an unlocked vault in the background if that was not done for a while. Problems are ignored, because the
        ///     cached vault can still be used.
        /// </summary>
        /// <param name="account">The account.</param>
        public void SyncIfOld(VaultAccount account)
        {
            lock (_lastSync)
            {
                if (_lastSync.TryGetValue(account.Id, out var last) && Environment.TickCount64 - last < SyncInterval.TotalMilliseconds) return;
                _lastSync[account.Id] = Environment.TickCount64;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await _vaults.SyncAsync(account, CancellationToken.None);
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    _api.LogDebug(nameof(VaultActions), $"Background synchronization failed: {exception.GetType().Name}");
                }
            });
        }

        #endregion

        #region Unlock

        /// <summary>
        ///     Asks for the master password and unlocks a vault.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="query">The query to return to.</param>
        public void Unlock(VaultAccount account, string query) => _dispatcher.BeginInvoke(() =>
        {
            var window = new PasswordWindow($"Unlock {account.Name}", async (password, token) =>
            {
                try
                {
                    await _vaults.UnlockAsync(account, password, token);
                    return null;
                }
                catch (VaultException exception)
                {
                    return exception.ToUserText();
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException or InvalidOperationException)
                {
                    return "The vault cannot be stored or read on this computer.";
                }
            });
            if (window.ShowDialog() == true) ReturnTo(query);
        });

        #endregion

        #endregion

        #region Private Methods

        #region Confirm

        /// <summary>
        ///     Asks for the master password again.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <returns>True if it was right.</returns>
        private bool Confirm(VaultAccount account) =>
            new PasswordWindow("This item is protected", async (password, _) => await _vaults.CheckPasswordAsync(account, password) ? null : "The master password is wrong.").ShowDialog() == true;

        #endregion

        #region NoteSync

        /// <summary>
        ///     Notes that a vault is current.
        /// </summary>
        /// <param name="account">The account.</param>
        private void NoteSync(VaultAccount account)
        {
            lock (_lastSync) _lastSync[account.Id] = Environment.TickCount64;
        }

        #endregion

        #region ReturnTo

        /// <summary>
        ///     Shows Flow again with the query from before.
        /// </summary>
        /// <param name="query">The query.</param>
        private void ReturnTo(string query)
        {
            _api.ShowMainWindow();
            _api.ChangeQuery(query, true);
        }

        #endregion

        #endregion
    }
}
