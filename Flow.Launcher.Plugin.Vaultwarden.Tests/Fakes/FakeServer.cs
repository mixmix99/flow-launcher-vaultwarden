using System.Net;
using System.Text;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes
{
    /// <summary>
    ///     Answers requests with prepared answers and keeps what was sent.
    /// </summary>
    public sealed class FakeServer : HttpMessageHandler
    {
        #region Constants + Static Fields

        /// <summary>
        ///     A derivation answer with few iterations, so tests are fast.
        /// </summary>
        public const string Prelogin = """{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}""";

        /// <summary>
        ///     A successful login answer.
        /// </summary>
        public const string Tokens = """{"access_token":"access-secret","refresh_token":"refresh-secret","expires_in":7200,"token_type":"Bearer"}""";

        #endregion

        #region Public Properties

        /// <summary>
        ///     Called with the path before an answer is sent.
        /// </summary>
        public Action<string>? BeforeAnswer { get; set; }

        /// <summary>
        ///     The sent requests: path and body.
        /// </summary>
        public List<(string Path, string Body, HttpRequestMessage Request)> Requests { get; } = [];

        #endregion

        #region Private Fields

        /// <summary>
        ///     The prepared answers.
        /// </summary>
        private readonly Queue<(HttpStatusCode Status, string Body)> _answers = new();

        #endregion

        #region Public Methods

        #region Answer

        /// <summary>
        ///     Adds an answer.
        /// </summary>
        /// <param name="status">The status.</param>
        /// <param name="body">The body.</param>
        /// <returns>This server.</returns>
        public FakeServer Answer(HttpStatusCode status, string body)
        {
            _answers.Enqueue((status, body));
            return this;
        }

        #endregion

        #endregion

        #region Protected Methods

        #region SendAsync

        /// <inheritdoc />
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri!.PathAndQuery, request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken), request));
            if (_answers.Count == 0) throw new HttpRequestException("No connection.");

            BeforeAnswer?.Invoke(request.RequestUri.PathAndQuery);
            var (status, body) = _answers.Dequeue();
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }

        #endregion

        #endregion
    }
}
