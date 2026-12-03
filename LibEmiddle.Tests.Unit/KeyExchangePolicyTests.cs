using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.API.Builders;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Diagnostics;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that a key exchange configuration is either in effect or refused. A setting that
    /// is accepted and then ignored would leave the caller believing sessions are protected
    /// against quantum attack when they are not.
    /// </summary>
    [TestClass]
    public class KeyExchangePolicyTests
    {
        private static LibEmiddleClientOptions InMemoryOptions() => new()
        {
            TransportType = TransportType.InMemory
        };

        private static void AssertRefusesToStart(LibEmiddleClientOptions options, string expectedInMessage)
        {
            var ex = Assert.ThrowsException<LibEmiddleException>(() => new LibEmiddleClient(options));

            Assert.AreEqual(LibEmiddleErrorCode.UnsupportedConfiguration, ex.ErrorCode);
            StringAssert.Contains(ex.Message, expectedInMessage);
        }

        // ---------------------------------------------------------------
        // Unimplemented settings stop the client from starting
        // ---------------------------------------------------------------

        [TestMethod]
        public void Client_InPostQuantumOnlyMode_RefusesToStart()
        {
            var options = InMemoryOptions();
            options.KeyExchangeMode = KeyExchangeMode.PostQuantum;

            AssertRefusesToStart(options, "KeyExchangeMode.PostQuantum is not implemented");
        }

        [TestMethod]
        public void Client_WithPostQuantumFallbackEnabled_RefusesToStart()
        {
            var options = InMemoryOptions();
            options.EnablePostQuantumFallback = true;

            AssertRefusesToStart(options, "EnablePostQuantumFallback is not implemented");
        }

        [TestMethod]
        public void Client_WithPostQuantumOptionsInClassicalMode_RefusesToStart()
        {
            var options = InMemoryOptions();
            options.PostQuantumOptions = new PostQuantumOptions();

            AssertRefusesToStart(options, "PostQuantumOptions requires KeyExchangeMode to be Hybrid");
        }

        /// <summary>
        /// On a platform without ML-KEM/ML-DSA, hybrid mode must stop the client from starting
        /// rather than quietly running classical. Only such a platform can exercise this.
        /// </summary>
        [TestMethod]
        public void Client_InHybridMode_OnAPlatformWithoutSupport_RefusesToStart()
        {
            if (Crypto.PostQuantum.PostQuantumPrimitives.IsSupported)
            {
                Assert.Inconclusive("This platform provides ML-KEM and ML-DSA, so the unsupported-platform path cannot run here.");
            }

            var options = InMemoryOptions();
            options.KeyExchangeMode = KeyExchangeMode.Hybrid;

            AssertRefusesToStart(options, "KeyExchangeMode.Hybrid is unavailable");
        }

        [TestMethod]
        public void Client_WithUnknownKeyExchangeMode_RefusesToStart()
        {
            var options = InMemoryOptions();
            options.KeyExchangeMode = (KeyExchangeMode)42;

            AssertRefusesToStart(options, "Unknown KeyExchangeMode");
        }

        [TestMethod]
        [DataRow("3.5", DisplayName = "newer minor than this library implements")]
        [DataRow("4.0", DisplayName = "newer major than this library implements")]
        [DataRow("latest", DisplayName = "not a version")]
        [DataRow("", DisplayName = "empty")]
        public void Client_WithUnusableMinimumProtocolVersion_RefusesToStart(string minimumVersion)
        {
            var options = InMemoryOptions();
            options.SecurityPolicy.MinimumProtocolVersion = minimumVersion;

            AssertRefusesToStart(options, "MinimumProtocolVersion");
            Assert.IsTrue(options.SecurityPolicy.Validate().Any(e => e.Contains("MinimumProtocolVersion")));
        }

        [TestMethod]
        public void Options_Validate_ReportsTheSameKeyExchangeErrorsTheClientEnforces()
        {
            var options = InMemoryOptions();
            options.KeyExchangeMode = KeyExchangeMode.PostQuantum;
            options.EnablePostQuantumFallback = true;

            var errors = options.Validate();

            CollectionAssert.IsSubsetOf(options.GetKeyExchangeErrors(), errors);
            Assert.AreEqual(2, options.GetKeyExchangeErrors().Count);
        }

        [TestMethod]
        public void Builder_KeyExchangeSettings_ReachTheOptionsTheClientReads()
        {
            LibEmiddleClientOptions options = LibEmiddleClientBuilder.Create()
                .WithSecurity(security => security
                    .UseKeyExchangeMode(KeyExchangeMode.Hybrid)
                    .EnablePostQuantumFallback())
                .BuildOptions();

            Assert.AreEqual(KeyExchangeMode.Hybrid, options.KeyExchangeMode);
            Assert.IsTrue(options.EnablePostQuantumFallback);
        }

        [TestMethod]
        public void ProductionPreset_RequiresAProtocolVersionThisLibraryImplements()
        {
            LibEmiddleClientOptions options = LibEmiddleClientBuilder
                .CreateForProduction("https://example.invalid")
                .BuildOptions();

            Assert.AreEqual(0, options.SecurityPolicy.Validate().Count,
                "The preset's minimum protocol version must be one a peer running this library can meet.");
        }

        // ---------------------------------------------------------------
        // Classical remains the default and carries no post-quantum fields
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task Client_ByDefault_PublishesAClassicalBundleWithoutPostQuantumFields()
        {
            using var client = new LibEmiddleClient(InMemoryOptions());
            await client.InitializeAsync();

            X3DHPublicBundle bundle = await client.GetPublicKeyBundleAsync(2);
            string json = JsonSerialization.Serialize(bundle);

            Assert.AreEqual(CipherSuite.Classical, bundle.CipherSuite);
            Assert.IsFalse(json.Contains("cipherSuite", StringComparison.OrdinalIgnoreCase), json);
            Assert.IsFalse(json.Contains("postQuantum", StringComparison.OrdinalIgnoreCase), json);
        }

        // ---------------------------------------------------------------
        // Protocol version enforcement
        // ---------------------------------------------------------------

        [TestMethod]
        [DataRow("3.0", true)]
        [DataRow("LibEmiddle/v3.0", true)]
        [DataRow("3.7", true, DisplayName = "newer minor is a non-breaking enhancement")]
        [DataRow("", false, DisplayName = "only a protocol 2 bundle could omit the version")]
        [DataRow("2.0", false, DisplayName = "older major: its messages have unauthenticated headers")]
        [DataRow("4.0", false, DisplayName = "newer major cannot be assumed compatible")]
        [DataRow("three", false)]
        [DataRow("3", false)]
        [DataRow("-3.0", false)]
        public async Task ClassicalBundle_ProtocolVersion_IsChecked(string version, bool expectedValid)
        {
            using var cryptoProvider = new CryptoProvider();
            var protocol = new X3DHProtocol(cryptoProvider);
            X3DHPublicBundle bundle = (await protocol.CreateKeyBundleAsync(Sodium.GenerateEd25519KeyPair(), 1)).ToPublicBundle();

            bundle.ProtocolVersion = version; // unsigned in the classical suite, so it can be set freely

            Assert.AreEqual(expectedValid, await protocol.ValidateKeyBundleAsync(bundle));
        }

        [TestMethod]
        [DataRow(3, 0, true)]
        [DataRow(3, 9, true)]
        [DataRow(2, 9, false)]
        [DataRow(4, 0, false)]
        public void ProtocolVersion_IsCompatible_OnlyWithinTheSupportedMajorRange(int major, int minor, bool expected)
        {
            Assert.AreEqual(expected, ProtocolVersion.IsCompatible(major, minor));
        }

        // ---------------------------------------------------------------
        // Hybrid mode end to end through the client (needs platform support)
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task Client_InHybridMode_PublishesBundlesOnlyAHybridPeerAccepts()
        {
            PostQuantumTestSupport.RequirePlatformSupport();
            using var scope = new ClientIdentityScope();

            using var client = new LibEmiddleClient(scope.Options(KeyExchangeMode.Hybrid));
            await client.InitializeAsync();
            X3DHPublicBundle bundle = await client.GetPublicKeyBundleAsync(2);

            using var cryptoProvider = new CryptoProvider();
            Assert.AreEqual(CipherSuite.HybridMlKem1024MlDsa87, bundle.CipherSuite);
            Assert.IsTrue(await PostQuantumTestSupport.CreateHybridProtocol(cryptoProvider).ValidateKeyBundleAsync(bundle));
            Assert.IsFalse(await new X3DHProtocol(cryptoProvider).ValidateKeyBundleAsync(bundle));
        }

        [TestMethod]
        public async Task Client_InHybridMode_KeepsItsMlDsaIdentityAcrossRestarts()
        {
            PostQuantumTestSupport.RequirePlatformSupport();
            using var scope = new ClientIdentityScope();

            byte[] first = await PublishedFingerprintAsync(scope.Options(KeyExchangeMode.Hybrid));
            byte[] second = await PublishedFingerprintAsync(scope.Options(KeyExchangeMode.Hybrid));

            CollectionAssert.AreEqual(first, second,
                "A restarted client must present the same hybrid identity, or peers would see a new identity every run.");
        }

        [TestMethod]
        public async Task Diagnostics_ReportTheKeyExchangeModeActuallyInUse()
        {
            using var classical = new LibEmiddleDiagnostics();
            using var hybrid = new LibEmiddleDiagnostics(KeyExchangeMode.Hybrid);

            var classicalReport = await classical.GenerateDiagnosticReportAsync();
            var hybridReport = await hybrid.GenerateDiagnosticReportAsync();

            Assert.AreEqual(KeyExchangeMode.Classical, classicalReport.Configuration.KeyExchangeMode);
            Assert.IsFalse(classicalReport.Cryptography.PostQuantumEnabled);
            Assert.AreEqual(KeyExchangeMode.Hybrid, hybridReport.Configuration.KeyExchangeMode);
            Assert.IsTrue(hybridReport.Cryptography.PostQuantumEnabled);
        }

        private static async Task<byte[]> PublishedFingerprintAsync(LibEmiddleClientOptions options)
        {
            using var client = new LibEmiddleClient(options);
            await client.InitializeAsync();
            return (await client.GetPublicKeyBundleAsync(1)).ComputeIdentityFingerprint();
        }
    }
}
