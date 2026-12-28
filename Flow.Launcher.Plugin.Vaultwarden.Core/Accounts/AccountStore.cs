using System.Security.Cryptography;
using System.Text.Json;
using Flow.Launcher.Plugin.Vaultwarden.Core.Security;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Accounts
{
    /// <summary>
    ///     Stores the accounts as one DPAPI-protected text. Accounts are decrypted only when asked for. If the stored text cannot be
    ///     read, nothing is overwritten until the user resets it.
    /// </summary>
    /// <param name="read">Reads the protected text from the settings.</param>
    /// <param name="write">Writes the protected text to the settings and saves them.</param>
    public sealed class AccountStore(Func<string?> read, Action<string?> write)
    {
        #region Constants + Static Fields

        /// <summary>
        ///     The DPAPI purpose.
        /// </summary>
        private const string Purpose = "accounts";

        #endregion

        #region Private Fields

        /// <summary>
        ///     Keeps two changes from overwriting each other.
        /// </summary>
        private readonly Lock _lock = new();

        #endregion

        #region Public Methods

        #region Remove

        /// <summary>
        ///     Removes an account with its session token.
        /// </summary>
        /// <param name="id">The local id.</param>
        public void Remove(Guid id) => Change(accounts => accounts.RemoveAll(account => account.Id == id));

        #endregion

        #region Reset

        /// <summary>
        ///     Forgets all accounts, for the case that the stored text cannot be read any more.
        /// </summary>
        public void Reset()
        {
            lock (_lock) write(null);
        }

        #endregion

        #region Save

        /// <summary>
        ///     Adds an account, or replaces the one with the same id.
        /// </summary>
        /// <param name="account">The account.</param>
        public void Save(VaultAccount account) => Change(accounts =>
        {
            var index = accounts.FindIndex(existing => existing.Id == account.Id);
            if (index < 0) accounts.Add(account);
            else accounts[index] = account;
        });

        #endregion

        #region TryLoad

        /// <summary>
        ///     Loads the accounts.
        /// </summary>
        /// <param name="accounts">The accounts, empty if there are none or they cannot be read.</param>
        /// <returns>False if accounts are stored but cannot be read, for example under another Windows user.</returns>
        public bool TryLoad(out List<VaultAccount> accounts)
        {
            accounts = [];
            var text = read();
            if (string.IsNullOrEmpty(text)) return true;

            var protectedData = new byte[text.Length];
            if (!Convert.TryFromBase64String(text, protectedData, out var length)) return false;
            if (!DpapiProtector.TryUnprotect(protectedData[..length], Purpose, out var data)) return false;

            try
            {
                accounts = JsonSerializer.Deserialize<List<VaultAccount>>(data) ?? [];
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
            }
        }

        #endregion

        #region ReplaceToken

        /// <summary>
        ///     Replaces the session token of an account, if the account still has the expected one.
        /// </summary>
        /// <param name="id">The local id.</param>
        /// <param name="expected">The token to replace.</param>
        /// <param name="refreshToken">The new token. Empty means that a new sign-in is needed.</param>
        /// <returns>False if the account was removed or signed in again in the meantime.</returns>
        public bool ReplaceToken(Guid id, string expected, string refreshToken)
        {
            var isReplaced = false;
            Change(accounts =>
            {
                var index = accounts.FindIndex(account => account.Id == id && account.RefreshToken == expected);
                if (index < 0) return;

                accounts[index] = accounts[index].WithToken(refreshToken);
                isReplaced = true;
            });
            return isReplaced;
        }

        #endregion

        #endregion

        #region Private Methods

        #region Change

        /// <summary>
        ///     Loads, changes and stores the accounts.
        /// </summary>
        /// <param name="change">The change.</param>
        /// <exception cref="InvalidOperationException">The stored accounts cannot be read.</exception>
        private void Change(Action<List<VaultAccount>> change)
        {
            lock (_lock)
            {
                if (!TryLoad(out var accounts)) throw new InvalidOperationException("The stored accounts cannot be read.");

                change(accounts);
                var data = JsonSerializer.SerializeToUtf8Bytes(accounts);
                try
                {
                    write(Convert.ToBase64String(DpapiProtector.Protect(data, Purpose)));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(data);
                }
            }
        }

        #endregion

        #endregion
    }
}
