using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using LibEmiddle.Abstractions;
using LibEmiddle.Crypto.PostQuantum;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Shared helpers for tests that need ML-KEM / ML-DSA from the operating system.
    /// </summary>
    internal static class PostQuantumTestSupport
    {
        /// <summary>
        /// Set to "1" (for example in a CI job that is known to have platform support) to turn
        /// "skipped because the platform lacks ML-KEM/ML-DSA" into a test failure, so the
        /// post-quantum tests can never be skipped there without anyone noticing.
        /// </summary>
        public const string RequireEnvironmentVariable = "LIBEMIDDLE_REQUIRE_PQC";

        /// <summary>
        /// Marks the test inconclusive (or failed, see <see cref="RequireEnvironmentVariable"/>)
        /// when the platform has no ML-KEM / ML-DSA.
        /// </summary>
        public static void RequirePlatformSupport()
        {
            if (PostQuantumPrimitives.IsSupported)
                return;

            if (Environment.GetEnvironmentVariable(RequireEnvironmentVariable) == "1")
            {
                Assert.Fail($"{RequireEnvironmentVariable}=1 but this platform does not provide ML-KEM and ML-DSA.");
            }

            Assert.Inconclusive("This platform does not provide ML-KEM and ML-DSA; post-quantum test skipped.");
        }

        /// <summary>
        /// Creates an X3DH endpoint for the hybrid suite with a fresh ML-DSA-87 identity.
        /// </summary>
        public static X3DHProtocol CreateHybridProtocol(ICryptoProvider cryptoProvider, string minimumProtocolVersion = "2.0")
        {
            return new X3DHProtocol(cryptoProvider, new X3DHOptions
            {
                CipherSuite = CipherSuite.HybridMlKem1024MlDsa87,
                MinimumProtocolVersion = minimumProtocolVersion,
                PostQuantumIdentityKeyPair = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87)
            });
        }
    }
}
