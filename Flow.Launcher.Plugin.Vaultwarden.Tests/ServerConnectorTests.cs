using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Flow.Launcher.Plugin.Vaultwarden.Core.Protocol;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests
{
    /// <summary>
    ///     Checks connecting to servers with several addresses.
    /// </summary>
    public class ServerConnectorTests
    {
        #region Public Methods

        #region Connect_FirstAddressSilent_UsesNextQuickly

        /// <summary>
        ///     An address that never answers (from the range reserved for documentation) does not block the next one.
        /// </summary>
        [Fact]
        public async Task Connect_FirstAddressSilent_UsesNextQuickly()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var watch = Stopwatch.StartNew();

            using var socket = await ServerConnector.ConnectAsync([IPAddress.Parse("192.0.2.1"), IPAddress.Loopback], ((IPEndPoint)listener.LocalEndpoint).Port, CancellationToken.None);

            Assert.True(socket.Connected);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"Took {watch.Elapsed}.");
        }

        #endregion

        #region Connect_NoAddress_Throws

        /// <summary>
        ///     Without any address the connection fails instead of waiting.
        /// </summary>
        [Fact]
        public async Task Connect_NoAddress_Throws() => await Assert.ThrowsAsync<SocketException>(() => ServerConnector.ConnectAsync([], 443, CancellationToken.None));

        #endregion

        #region Connect_Cancelled_Stops

        /// <summary>
        ///     Cancelling ends the attempt.
        /// </summary>
        [Fact]
        public async Task Connect_Cancelled_Stops()
        {
            using var cancellation = new CancellationTokenSource(100);

            await Assert.ThrowsAnyAsync<Exception>(() => ServerConnector.ConnectAsync([IPAddress.Parse("192.0.2.1")], 443, cancellation.Token)).WaitAsync(TimeSpan.FromSeconds(5));
        }

        #endregion

        #endregion
    }
}
