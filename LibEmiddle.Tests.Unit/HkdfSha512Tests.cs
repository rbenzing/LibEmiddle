using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Security.Cryptography;
using LibEmiddle.Core;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests the HKDF-SHA-512 wrapper over libsodium against .NET's independent HKDF
    /// implementation, including the edge cases (empty salt, empty info) the hybrid suite
    /// relies on.
    /// </summary>
    [TestClass]
    public class HkdfSha512Tests
    {
        [TestMethod]
        [DataRow(32, 16, 24, 32, DisplayName = "salt and info")]
        [DataRow(32, 0, 24, 32, DisplayName = "empty salt (RFC 5869 default of 64 zero bytes)")]
        [DataRow(32, 16, 0, 32, DisplayName = "empty info")]
        [DataRow(160, 32, 97, 32, DisplayName = "handshake-sized input")]
        [DataRow(32, 64, 24, 64, DisplayName = "full-length output")]
        [DataRow(1, 0, 0, 1, DisplayName = "smallest input and output")]
        public void Derive_MatchesAnIndependentImplementation(int ikmLength, int saltLength, int infoLength, int outputLength)
        {
            byte[] ikm = RandomNumberGenerator.GetBytes(ikmLength);
            byte[] salt = RandomNumberGenerator.GetBytes(saltLength);
            byte[] info = RandomNumberGenerator.GetBytes(infoLength);

            byte[] expected = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, outputLength, salt, info);
            byte[] actual = Sodium.HkdfSha512Derive(ikm, salt, info, outputLength);

            CollectionAssert.AreEqual(expected, actual);
        }

        [TestMethod]
        public void ExtractAndExpand_MatchAnIndependentImplementation()
        {
            byte[] ikm = RandomNumberGenerator.GetBytes(32);
            byte[] salt = RandomNumberGenerator.GetBytes(32);
            byte[] info = "label"u8.ToArray();

            byte[] prk = Sodium.HkdfSha512Extract(salt, ikm);

            Assert.AreEqual(Sodium.HkdfSha512PrkBytes, prk.Length);
            CollectionAssert.AreEqual(HKDF.Extract(HashAlgorithmName.SHA512, ikm, salt), prk);
            CollectionAssert.AreEqual(
                HKDF.Expand(HashAlgorithmName.SHA512, prk, 32, info),
                Sodium.HkdfSha512Expand(prk, info, 32));
        }

        /// <summary>
        /// RFC 5869-style known answer for SHA-512 (IKM = 22 bytes of 0x0b, salt = 0x00..0x0c,
        /// info = 0xf0..0xf9, L = 42), as published in the Wycheproof / cryptography test suites.
        /// </summary>
        [TestMethod]
        public void Derive_KnownAnswer()
        {
            byte[] ikm = Convert.FromHexString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
            byte[] salt = Convert.FromHexString("000102030405060708090a0b0c");
            byte[] info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
            byte[] expected = Convert.FromHexString(
                "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb");

            CollectionAssert.AreEqual(expected, Sodium.HkdfSha512Derive(ikm, salt, info, 42));
        }

        [TestMethod]
        public void Derive_EmptyInputKeyMaterial_Throws()
        {
            // Deriving a key from nothing must be an error, never a silently substituted constant.
            Assert.ThrowsException<ArgumentException>(() => Sodium.HkdfSha512Derive(Array.Empty<byte>()));
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(65)]
        [DataRow(-1)]
        public void Expand_OutputLengthOutOfRange_Throws(int outputLength)
        {
            byte[] prk = new byte[Sodium.HkdfSha512PrkBytes];

            Assert.ThrowsException<ArgumentOutOfRangeException>(() => Sodium.HkdfSha512Expand(prk, default, outputLength));
        }

        [TestMethod]
        [DataRow(32)]
        [DataRow(63)]
        [DataRow(65)]
        public void Expand_PrkOfTheWrongLength_Throws(int prkLength)
        {
            // The native function reads exactly 64 bytes; a shorter buffer would be read out of bounds.
            Assert.ThrowsException<ArgumentException>(() => Sodium.HkdfSha512Expand(new byte[prkLength], default, 32));
        }
    }
}
