using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading.Tasks;
using LibEmiddle.Abstractions;
using LibEmiddle.Diagnostics;
using LibEmiddle.Domain.Diagnostics;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that the diagnostics only ever contact the server the client was configured with.
    /// </summary>
    [TestClass]
    public class NetworkHealthCheckTests
    {
        private static HealthCheckContext Context() => new()
        {
            Registration = new HealthCheckRegistration { Name = "Network Connectivity" }
        };

        private static int RegisteredNetworkChecks(LibEmiddleDiagnostics diagnostics)
        {
            var checks = (System.Collections.IEnumerable)typeof(LibEmiddleDiagnostics)
                .GetField("_healthChecks", BindingFlags.NonPublic | BindingFlags.Instance)
                .GetValue(diagnostics);

            return checks.OfType<NetworkHealthCheck>().Count();
        }

        [TestMethod]
        public void Diagnostics_WithoutAServerEndpoint_MakeNoNetworkCheck()
        {
            using var diagnostics = new LibEmiddleDiagnostics();

            Assert.AreEqual(0, RegisteredNetworkChecks(diagnostics),
                "With no server configured there is nothing of the user's to reach, and nothing else may be contacted.");
        }

        [TestMethod]
        public void Diagnostics_WithAServerEndpoint_CheckThatEndpoint()
        {
            using var diagnostics = new LibEmiddleDiagnostics(serverEndpoint: new Uri("https://chat.example.invalid"));

            Assert.AreEqual(1, RegisteredNetworkChecks(diagnostics));
        }

        [TestMethod]
        public async Task Check_WhenTheConfiguredServerAcceptsConnections_IsHealthy()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var check = new NetworkHealthCheck(new Uri($"wss://127.0.0.1:{port}/mailbox"));

                HealthCheckResult result = await check.CheckAsync(Context());

                Assert.AreEqual(HealthStatus.Healthy, result.Status, result.Description);
                Assert.AreEqual($"127.0.0.1:{port}", result.Data["Endpoint"]);
            }
            finally
            {
                listener.Stop();
            }
        }

        [TestMethod]
        public async Task Check_WhenTheConfiguredServerRefusesConnections_IsUnhealthy()
        {
            // Bind a port to learn a free one, then release it so that nothing is listening there.
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            var check = new NetworkHealthCheck(new Uri($"https://127.0.0.1:{port}"));

            HealthCheckResult result = await check.CheckAsync(Context());

            Assert.AreEqual(HealthStatus.Critical, result.Status, result.Description);
            Assert.IsInstanceOfType(result.Exception, typeof(SocketException));
        }
    }
}
