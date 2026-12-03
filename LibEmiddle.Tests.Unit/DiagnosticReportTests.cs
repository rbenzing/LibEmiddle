using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibEmiddle.Abstractions;
using LibEmiddle.API;
using LibEmiddle.Diagnostics;
using LibEmiddle.Domain.Diagnostics;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that a diagnostic report says what the diagnostics found.
    /// </summary>
    [TestClass]
    public class DiagnosticReportTests
    {
        private sealed class FixedHealthCheck(string name, Func<HealthCheckResult> result) : ILibEmiddleHealthCheck
        {
            public string Name => name;
            public IEnumerable<string> Tags => [];

            public Task<HealthCheckResult> CheckAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
                Task.FromResult(result());
        }

        [TestMethod]
        public async Task Report_ContainsTheResultOfEveryHealthCheck()
        {
            using var diagnostics = new LibEmiddleDiagnostics();
            diagnostics.RegisterHealthCheck(new FixedHealthCheck("Queue depth",
                () => HealthCheckResult.Degraded("Queue is filling up", null, new Dictionary<string, object> { ["Depth"] = 900 })));

            DiagnosticReport report = await diagnostics.GenerateDiagnosticReportAsync();

            CollectionAssert.AreEquivalent(
                new[] { "Core Components", "Memory Usage", "Queue depth" },
                report.HealthChecks.Select(check => check.Name).ToList(),
                "Every registered health check is run for a report, so every result belongs in it.");

            HealthCheckSummary queue = report.HealthChecks.Single(check => check.Name == "Queue depth");
            Assert.AreEqual(HealthStatus.Warning, queue.Status);
            Assert.AreEqual("Queue is filling up", queue.Description);
            Assert.AreEqual(900, queue.Data["Depth"]);
            Assert.IsNull(queue.Error);
        }

        [TestMethod]
        public async Task Report_RecordsAHealthCheckThatFailsOrThrows_AsCritical_WithTheReason()
        {
            using var diagnostics = new LibEmiddleDiagnostics();
            diagnostics.RegisterHealthCheck(new FixedHealthCheck("Storage",
                () => HealthCheckResult.Unhealthy("Disk is full", new InvalidOperationException("no space left"))));
            diagnostics.RegisterHealthCheck(new FixedHealthCheck("Broken check",
                () => throw new TimeoutException("probe timed out")));

            DiagnosticReport report = await diagnostics.GenerateDiagnosticReportAsync();

            HealthCheckSummary storage = report.HealthChecks.Single(check => check.Name == "Storage");
            Assert.AreEqual(HealthStatus.Critical, storage.Status);
            Assert.AreEqual("no space left", storage.Error);

            HealthCheckSummary broken = report.HealthChecks.Single(check => check.Name == "Broken check");
            Assert.AreEqual(HealthStatus.Critical, broken.Status, "A check that cannot run has not shown the component is healthy.");
            Assert.AreEqual("probe timed out", broken.Error);
        }

        [TestMethod]
        public async Task Report_StatesTheVersionOfTheLibraryThatProducedIt()
        {
            using var diagnostics = new LibEmiddleDiagnostics();

            DiagnosticReport report = await diagnostics.GenerateDiagnosticReportAsync();

            Assert.AreEqual(typeof(LibEmiddleClient).Assembly.GetName().Version.ToString(3), report.ClientVersion);
        }
    }
}
