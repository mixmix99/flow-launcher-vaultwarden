using Flow.Launcher.Plugin.Vaultwarden.Core.Accounts;
using Flow.Launcher.Plugin.Vaultwarden.Core.Vault;
using Flow.Launcher.Plugin.Vaultwarden.Model;

namespace Flow.Launcher.Plugin.Vaultwarden.Results
{
    /// <summary>
    ///     Finds items and builds their rows. Rows contain names and the first website, but never secrets. User names only appear if the user turned that on.
    /// </summary>
    /// <param name="api">The Flow API.</param>
    /// <param name="vaults">The vaults.</param>
    /// <param name="actions">What the rows do.</param>
    /// <param name="settings">The settings.</param>
    /// <param name="iconPath">The icon.</param>
    internal sealed class VaultSearch(IPublicAPI api, VaultService vaults, VaultActions actions, Settings settings, string iconPath)
    {
        #region Nested Records

        /// <summary>
        ///     The item a row stands for, to build its menu.
        /// </summary>
        /// <param name="Account">The account.</param>
        /// <param name="Item">The item.</param>
        public sealed record Entry(VaultAccount Account, VaultItem Item);

        #endregion

        #region Constants + Static Fields

        /// <summary>
        ///     The score of rows that have to stay on top.
        /// </summary>
        private const int TopScore = 100_000;

        /// <summary>
        ///     The score of items found by their user name, website or organization.
        /// </summary>
        private const int DetailsScore = 60;

        /// <summary>
        ///     Added to the score of items found by their name, so they come first.
        /// </summary>
        private const int NameScore = 100;

        /// <summary>
        ///     The score of items found by their notes.
        /// </summary>
        private const int NotesScore = 20;

        /// <summary>
        ///     The largest number of items shown.
        /// </summary>
        private const int MaxItems = 50;

        #endregion

        #region Public Methods

        #region BuildMenu

        /// <summary>
        ///     Builds the menu of an item: user name, password and one-time code, then websites, custom fields, notes and files.
        /// </summary>
        /// <param name="entry">The item.</param>
        /// <returns>The rows.</returns>
        public List<Result> BuildMenu(Entry entry)
        {
            var (account, item) = entry;
            if (vaults.Find(account.Id) is not { } vault) return [];

            var rows = new List<Result>();
            foreach (var field in vault.GetFields(item))
            {
                var value = field.IsSecret ? "••••••••" : ReadVisible(vault, item, field);
                if (field.IsWebsite && VaultActions.IsWebsite(value, out _)) rows.Add(CreateRow("Open website", value, _ => actions.OpenWebsite(value), glyph: MenuIcons.OpenWebsite));
                rows.Add(CreateRow($"Copy {field.Label}", value, _ => actions.Copy(account, item, field), glyph: MenuIcons.ForField(field)));
            }

            foreach (var file in vault.GetFiles(item)) rows.Add(CreateRow($"Save file {file.Name}", file.Size, _ => actions.SaveFile(account, item, file), glyph: MenuIcons.File));

            for (var index = 0; index < rows.Count; index++) rows[index].Score = rows.Count - index;
            return rows;
        }

        #endregion

        #region Search

        /// <summary>
        ///     Finds the rows for a query.
        /// </summary>
        /// <param name="accounts">The accounts.</param>
        /// <param name="search">The search text without the keyword.</param>
        /// <param name="query">The complete query, to return to it.</param>
        /// <param name="token">Cancelled when the user types on.</param>
        /// <returns>The rows.</returns>
        public List<Result> Search(IReadOnlyList<VaultAccount> accounts, string search, string query, CancellationToken token)
        {
            var rows = new List<Result>();
            var items = new List<Result>();
            foreach (var account in accounts)
            {
                if (vaults.Find(account.Id) is { } vault)
                {
                    actions.SyncIfOld(account);
                    items.AddRange(FindItems(account, vault, search, accounts.Count > 1, token));
                    if (search.Length == 0 && vault.UnreadableCount > 0) rows.Add(CreateRow($"{vault.UnreadableCount} items cannot be read", $"{account.Name}: they use a format this plugin does not support", _ => { }));
                }
                else if (account.RefreshToken.Length == 0) rows.Add(CreateRow($"Sign in to {account.Name} again", "The session has ended", _ => actions.SignIn(account, query), TopScore));
                else rows.Add(CreateRow($"Unlock {account.Name}", "Enter the master password", _ => actions.Unlock(account, query), TopScore));
            }

            rows.AddRange(items.OrderByDescending(row => row.Score).ThenBy(row => row.Title, StringComparer.CurrentCultureIgnoreCase).Take(MaxItems));
            if (!accounts.Any(account => vaults.Find(account.Id) is not null)) return rows;

            AddCommand(rows, search, "Lock vaults", "Clears the keys from memory", _ => LockVaults());
            AddCommand(rows, search, "Sync vaults", "Loads changes from the servers", context => _ = actions.SyncAsync(accounts, query));
            return rows;
        }

        #endregion

        #endregion

        #region Private Methods

        #region AddCommand

        /// <summary>
        ///     Adds a command if the search is empty or matches it.
        /// </summary>
        /// <param name="rows">The rows.</param>
        /// <param name="search">The search text.</param>
        /// <param name="title">The title.</param>
        /// <param name="subTitle">The second line.</param>
        /// <param name="action">What it does.</param>
        private void AddCommand(List<Result> rows, string search, string title, string subTitle, Action<ActionContext> action)
        {
            if (search.Length == 0 || title.StartsWith(search, StringComparison.OrdinalIgnoreCase)) rows.Add(CreateRow(title, subTitle, action, search.Length == 0 ? -1 : TopScore));
        }

        #endregion

        #region CreateRow

        /// <summary>
        ///     Creates a row.
        /// </summary>
        /// <param name="title">The title.</param>
        /// <param name="subTitle">The second line.</param>
        /// <param name="action">What it does.</param>
        /// <param name="score">The score.</param>
        /// <param name="glyph">The icon, or null for the one of the plugin.</param>
        /// <returns>The row.</returns>
        private Result CreateRow(string title, string subTitle, Action<ActionContext> action, int score = 0, GlyphInfo? glyph = null) => new()
        {
            Title = title,
            SubTitle = subTitle,
            IcoPath = iconPath,
            Glyph = glyph,
            Score = score,
            Action = context =>
            {
                action(context);
                return true;
            }
        };

        #endregion

        #region ReadVisible

        /// <summary>
        ///     Reads a value that is not secret.
        /// </summary>
        /// <param name="vault">The vault.</param>
        /// <param name="item">The item.</param>
        /// <param name="field">The field.</param>
        /// <returns>The value, or a note that it cannot be read.</returns>
        private static string ReadVisible(OpenVault vault, VaultItem item, VaultField field)
        {
            try
            {
                return vault.Read(item, field);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return "Cannot be read";
            }
        }

        #endregion

        #region ShortenWebsite

        /// <summary>
        ///     Shortens the first website to its server. The rest can contain tokens, and Flow stores the text of opened rows.
        /// </summary>
        /// <param name="websites">The addresses.</param>
        /// <returns>The short address, or null.</returns>
        private static string? ShortenWebsite(IReadOnlyList<string> websites)
        {
            foreach (var website in websites)
                if (VaultActions.IsWebsite(website, out var address)) return address.Authority;

            return null;
        }

        #endregion

        #region FindItems

        /// <summary>
        ///     Finds the items of a vault.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="vault">The vault.</param>
        /// <param name="search">The search text.</param>
        /// <param name="showAccount">Whether to show the name of the account.</param>
        /// <param name="token">Cancelled when the user types on.</param>
        /// <returns>The rows.</returns>
        private IEnumerable<Result> FindItems(VaultAccount account, OpenVault vault, string search, bool showAccount, CancellationToken token)
        {
            foreach (var item in vault.Items)
            {
                token.ThrowIfCancellationRequested();
                var score = 0;
                IList<int>? highlight = null;
                if (search.Length > 0)
                {
                    var name = api.FuzzySearch(search, item.Name);
                    if (name.IsSearchPrecisionScoreMet()) (score, highlight) = (NameScore + name.Score, name.MatchData);
                    else
                    {
                        // Flow's own matching rates long texts too low, so everything but the name only has to contain the words.
                        var match = item.Match(search);
                        if (match == VaultMatch.None) continue;
                        score = match == VaultMatch.Details ? DetailsScore : NotesScore;
                    }
                }

                var row = CreateRow(item.Name, string.Join(" · ", new[] { ShortenWebsite(item.Websites), settings.ShowUserNames ? item.UserName : null, item.Organization, showAccount ? account.Name : null }.Where(text => !string.IsNullOrEmpty(text))), context => CopyMain(account, item, context), score);
                row.TitleHighlightData = highlight;
                row.RecordKey = item.Id;
                row.ContextData = new Entry(account, item);
                yield return row;
            }
        }

        #endregion

        #region LockVaults

        /// <summary>
        ///     Locks all vaults, also for the next start.
        /// </summary>
        private void LockVaults()
        {
            try
            {
                vaults.LockAndForgetKeys();
            }
            catch (Exception exception) when (exception is System.IO.IOException or UnauthorizedAccessException)
            {
                api.ShowMsg("Vaultwarden", "The vaults are locked, but a stored key could not be deleted. They may open again when Flow starts.");
            }
        }

        #endregion

        #region CopyMain

        /// <summary>
        ///     Copies the most useful value: Enter the password (or the first secret), Ctrl+Enter the user name, Alt+Enter the
        ///     one-time code.
        /// </summary>
        /// <param name="account">The account.</param>
        /// <param name="item">The item.</param>
        /// <param name="context">The pressed keys.</param>
        private void CopyMain(VaultAccount account, VaultItem item, ActionContext context)
        {
            try
            {
                // A synchronization may have replaced the vault since the row was built.
                var fields = vaults.Find(account.Id)?.GetFields(item) ?? throw new ObjectDisposedException(nameof(OpenVault));
                var field = context.SpecialKeyState.CtrlPressed ? fields.FirstOrDefault(candidate => candidate.Key == VaultField.UserName)
                    : context.SpecialKeyState.AltPressed ? fields.FirstOrDefault(candidate => candidate.Key == VaultField.OneTimeCode)
                    : item.Type == VaultItemType.Login ? fields.FirstOrDefault(candidate => candidate.Key == VaultField.Password)
                    : fields.FirstOrDefault(candidate => candidate.IsSecret) ?? fields.FirstOrDefault();
                if (field is null) api.ShowMsg("Vaultwarden", "This item has no such value, or its organization hides it.");
                else actions.Copy(account, item, field);
            }
            catch (ObjectDisposedException)
            {
                api.ShowMsg("Vaultwarden", "The vault was locked. Unlock it again.");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                api.ShowMsg("Vaultwarden", "The item cannot be read.");
            }
        }

        #endregion

        #endregion
    }
}
