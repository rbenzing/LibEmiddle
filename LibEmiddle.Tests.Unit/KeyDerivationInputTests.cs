using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using LibEmiddle.Core;
using LibEmiddle.Crypto;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that key derivation refuses to run without key material. A key derived from
    /// nothing secret is a key anyone can compute, and it looks exactly like a real one.
    /// </summary>
    [TestClass]
    public class KeyDerivationInputTests
    {
        private static readonly byte[] Salt = Sodium.GenerateRandomBytes(32);
        private static readonly byte[] Info = [1, 2, 3];

        [TestMethod]
        public void HkdfSha256_WithEmptyKeyMaterial_Throws()
        {
            Assert.ThrowsException<ArgumentException>(() => Sodium.HkdfDerive(ReadOnlySpan<byte>.Empty, Salt, Info));
        }

        [TestMethod]
        public void HkdfSha256_WithKeyMaterial_StillDerives()
        {
            byte[] keyMaterial = Sodium.GenerateRandomBytes(32);

            byte[] first = Sodium.HkdfDerive(keyMaterial, Salt, Info);
            byte[] second = Sodium.HkdfDerive(keyMaterial, Salt, Info);

            Assert.AreEqual(32, first.Length);
            CollectionAssert.AreEqual(first, second);
        }

        [TestMethod]
        public void CryptoProvider_DeriveKey_WithEmptyKeyMaterial_Throws()
        {
            using var cryptoProvider = new CryptoProvider();

            Assert.ThrowsException<ArgumentException>(() => cryptoProvider.DeriveKey([], Salt, Info));
        }
    }
}
