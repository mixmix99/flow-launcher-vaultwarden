using System.Net;
using System.Net.Sockets;

namespace Flow.Launcher.Plugin.Vaultwarden.Core.Protocol
{
    /// <summary>
    ///     Opens the network connection to a server. .NET tries the addresses of a name one after another, so an IPv6 address that does
    ///     not answer blocks for about 20 seconds. Here the next address starts after a short delay, and the first connection wins.
    ///     Only the connection is opened here; encryption and certificate checks stay with <see cref="SocketsHttpHandler" />.
    /// </summary>
    internal static class ServerConnector
    {
        #region Constants + Static Fields

        /// <summary>
        ///     How long an address may take before the next one is tried as well (the value RFC 8305 recommends).
        /// </summary>
        private static readonly TimeSpan NextAddressDelay = TimeSpan.FromMilliseconds(250);

        #endregion

        #region Public Methods

        #region CreateHandler

        /// <summary>
        ///     Creates the message handler. Redirects are not followed, so a login never ends up at another address.
        /// </summary>
        /// <returns>The handler.</returns>
        public static SocketsHttpHandler CreateHandler() => new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectCallback = async (context, token) =>
            {
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, token);
                return new NetworkStream(await ConnectAsync(addresses, context.DnsEndPoint.Port, token), true);
            }
        };

        #endregion

        #region ConnectAsync

        /// <summary>
        ///     Connects to the first address that answers.
        /// </summary>
        /// <param name="addresses">The addresses, preferred one first.</param>
        /// <param name="port">The port.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The connected socket.</returns>
        /// <exception cref="SocketException">No address answers.</exception>
        public static async Task<Socket> ConnectAsync(IReadOnlyList<IPAddress> addresses, int port, CancellationToken token)
        {
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var running = new List<Task<Socket>>();
            Exception failure = new SocketException((int)SocketError.HostNotFound);
            var next = 0;
            try
            {
                while (next < addresses.Count || running is { Count: > 0 })
                {
                    if (next < addresses.Count) running.Add(ConnectAsync(addresses[next++], port, cancellation.Token));

                    var delay = next < addresses.Count ? Task.Delay(NextAddressDelay, cancellation.Token) : Task.Delay(Timeout.Infinite, cancellation.Token);
                    var finished = await Task.WhenAny(running.Append(delay));
                    if (finished is not Task<Socket> attempt)
                    {
                        token.ThrowIfCancellationRequested();
                        continue;
                    }

                    running.Remove(attempt);
                    if (attempt.IsCompletedSuccessfully) return attempt.Result;

                    token.ThrowIfCancellationRequested();
                    failure = attempt.Exception?.InnerException ?? failure;
                }

                throw failure;
            }
            finally
            {
                await cancellation.CancelAsync();
                foreach (var attempt in running) _ = attempt.ContinueWith(DisposeLate, TaskScheduler.Default);
            }
        }

        #endregion

        #endregion

        #region Private Methods

        #region ConnectAsync

        /// <summary>
        ///     Connects to one address.
        /// </summary>
        /// <param name="address">The address.</param>
        /// <param name="port">The port.</param>
        /// <param name="token">The cancellation token.</param>
        /// <returns>The connected socket.</returns>
        private static async Task<Socket> ConnectAsync(IPAddress address, int port, CancellationToken token)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), token);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        #endregion

        #region DisposeLate

        /// <summary>
        ///     Closes a connection that was opened after another one had already won.
        /// </summary>
        /// <param name="attempt">The finished attempt.</param>
        private static void DisposeLate(Task<Socket> attempt)
        {
            if (attempt.IsCompletedSuccessfully) attempt.Result.Dispose();
            else _ = attempt.Exception;
        }

        #endregion

        #endregion
    }
}
