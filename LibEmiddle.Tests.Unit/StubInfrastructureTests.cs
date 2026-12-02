using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Reflection;
using System.Linq;
using LibEmiddle.Infrastructure;
using LibEmiddle.Abstractions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// TEST-005: Verifies that stub infrastructure classes are internal and not
    /// reachable as registered implementations via the default production code paths.
    /// These stubs exist as scaffolding but must never silently replace real
    /// implementations in production-facing code.
    /// </summary>
    [TestClass]
    public class StubInfrastructureTests
    {
        private static readonly Assembly _libAssembly =
            typeof(LibEmiddle.Crypto.CryptoProvider).Assembly;

        // ---------------------------------------------------------------------------
        // 1. Visibility — stubs must not be part of the public API surface
        // ---------------------------------------------------------------------------

        [TestMethod]
        public void SessionBackupManagerStub_IsInternal_NotPublic()
        {
            var type = _libAssembly.GetType("LibEmiddle.Infrastructure.SessionBackupManagerStub",
                throwOnError: false, ignoreCase: false);

            Assert.IsNotNull(type, "SessionBackupManagerStub must exist in the assembly");
            Assert.IsFalse(type.IsPublic, "SessionBackupManagerStub must be internal, not public");
        }

        [TestMethod]
        public void AdvancedKeyRotationManagerStub_IsInternal_NotPublic()
        {
            var type = _libAssembly.GetType("LibEmiddle.Infrastructure.AdvancedKeyRotationManagerStub",
                throwOnError: false, ignoreCase: false);

            Assert.IsNotNull(type, "AdvancedKeyRotationManagerStub must exist in the assembly");
            Assert.IsFalse(type.IsPublic, "AdvancedKeyRotationManagerStub must be internal, not public");
        }

        [TestMethod]
        public void WebRTCTransportStub_IsInternal_NotPublic()
        {
            var type = _libAssembly.GetType("LibEmiddle.Infrastructure.WebRTCTransportStub",
                throwOnError: false, ignoreCase: false);

            Assert.IsNotNull(type, "WebRTCTransportStub must exist in the assembly");
            Assert.IsFalse(type.IsPublic, "WebRTCTransportStub must be internal, not public");
        }

        [TestMethod]
        public void ConnectionPoolStub_IsInternal_NotPublic()
        {
            var type = _libAssembly.GetType("LibEmiddle.Infrastructure.ConnectionPoolStub",
                throwOnError: false, ignoreCase: false);

            Assert.IsNotNull(type, "ConnectionPoolStub must exist in the assembly");
            Assert.IsFalse(type.IsPublic, "ConnectionPoolStub must be internal, not public");
        }

        // ---------------------------------------------------------------------------
        // 2. No stub type is stored in public fields / properties of any public type
        // ---------------------------------------------------------------------------

        [TestMethod]
        public void NoPublicType_HasField_OfStubType()
        {
            var stubTypes = new[]
            {
                _libAssembly.GetType("LibEmiddle.Infrastructure.SessionBackupManagerStub"),
                _libAssembly.GetType("LibEmiddle.Infrastructure.AdvancedKeyRotationManagerStub"),
                _libAssembly.GetType("LibEmiddle.Infrastructure.WebRTCTransportStub"),
                _libAssembly.GetType("LibEmiddle.Infrastructure.ConnectionPoolStub"),
            };

            // Walk all public types in the library assembly
            foreach (var publicType in _libAssembly.GetExportedTypes())
            {
                // Check instance fields
                foreach (var field in publicType.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                {
                    if (Array.Exists(stubTypes, s => s != null && s.IsAssignableFrom(field.FieldType)))
                    {
                        Assert.Fail(
                            $"Public type '{publicType.FullName}' has a field '{field.Name}' of stub type " +
                            $"'{field.FieldType.Name}'. Stubs must not be stored as fields of production types.");
                    }
                }

                // Check properties
                foreach (var prop in publicType.GetProperties(BindingFlags.Instance | BindingFlags.Public))
                {
                    if (Array.Exists(stubTypes, s => s != null && s.IsAssignableFrom(prop.PropertyType)))
                    {
                        Assert.Fail(
                            $"Public type '{publicType.FullName}' has a property '{prop.Name}' of stub type " +
                            $"'{prop.PropertyType.Name}'. Stubs must not be exposed through public properties.");
                    }
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 3. Post-quantum cryptography has no stub. The placeholder that returned random
        //    bytes and accepted any signature is gone and must not come back: a caller
        //    either gets real ML-KEM / ML-DSA or an exception.
        // ---------------------------------------------------------------------------

        [TestMethod]
        public void PostQuantumCrypto_HasNoStubImplementation()
        {
            var stubType = _libAssembly.GetType("LibEmiddle.Crypto.PostQuantum.PostQuantumCryptoStub",
                throwOnError: false);
            Assert.IsNull(stubType, "PostQuantumCryptoStub must not exist.");

            var postQuantumInterface = typeof(LibEmiddle.Abstractions.IPostQuantumCrypto);
            var implementations = _libAssembly.GetTypes()
                .Where(t => t.IsClass && !t.IsAbstract && postQuantumInterface.IsAssignableFrom(t))
                .Select(t => t.Name)
                .ToList();

            CollectionAssert.AreEqual(
                new[] { "PlatformPostQuantumCrypto" },
                implementations,
                "The only IPostQuantumCrypto implementation must be the one backed by the platform's ML-KEM / ML-DSA.");
        }
    }
}
