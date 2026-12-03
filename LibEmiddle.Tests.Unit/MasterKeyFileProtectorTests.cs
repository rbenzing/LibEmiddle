using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Security.Cryptography;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.KeyManagement;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests for the at-rest key protection used where there is no operating system key
    /// store: a random master key in an owner-only file, replacing a key derived from the
    /// (public) machine name and user name.
    /// </summary>
    [TestClass]
    public class MasterKeyFileProtectorTests
    {
        private string _directory;
        private string _masterKeyPath;

        [TestInitialize]
        public void Setup()
        {
            Sodium.Initialize();
            _directory = Path.Combine(Path.GetTempPath(), $"LibEmiddle_MasterKey_{Guid.NewGuid()}");
            _masterKeyPath = Path.Combine(_directory, "nested", "master.key");
        }

        [TestCleanup]
        public void Cleanup()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, recursive: true);
        }

        private static byte[] Secret() => RandomNumberGenerator.GetBytes(32);

        /// <summary>
        /// Builds a blob exactly as the retired scheme did: AES-256-GCM under the
        /// machine-name-derived key, no associated data, nonce prepended.
        /// </summary>
        private static byte[] ProtectWithLegacyScheme(byte[] data)
        {
            byte[] nonce = Sodium.GenerateRandomBytes(Constants.NONCE_SIZE);
            byte[] ciphertext = AES.AESEncrypt(data, MasterKeyFileProtector.DeriveLegacyMachineKey(), nonce, null);

            byte[] blob = new byte[nonce.Length + ciphertext.Length];
            nonce.CopyTo(blob, 0);
            ciphertext.CopyTo(blob, nonce.Length);
            return blob;
        }

        [TestMethod]
        public void ProtectThenUnprotect_ReturnsTheOriginalData()
        {
            var protector = new MasterKeyFileProtector(_masterKeyPath);
            byte[] secret = Secret();

            byte[] unprotected = protector.Unprotect(protector.Protect(secret), out bool wasLegacy);

            CollectionAssert.AreEqual(secret, unprotected);
            Assert.IsFalse(wasLegacy);
        }

        [TestMethod]
        public void MasterKey_IsARandom256BitKeyPersistedOnFirstUse()
        {
            new MasterKeyFileProtector(_masterKeyPath).Protect(Secret());
            new MasterKeyFileProtector(Path.Combine(_directory, "other", "master.key")).Protect(Secret());

            byte[] masterKey = File.ReadAllBytes(_masterKeyPath);
            byte[] otherMasterKey = File.ReadAllBytes(Path.Combine(_directory, "other", "master.key"));

            Assert.AreEqual(Constants.AES_KEY_SIZE, masterKey.Length);
            CollectionAssert.AreNotEqual(masterKey, otherMasterKey, "Each master key must be freshly random.");
            CollectionAssert.AreNotEqual(masterKey, MasterKeyFileProtector.DeriveLegacyMachineKey(),
                "The master key must not be the guessable machine-name key.");
        }

        [TestMethod]
        public void MasterKey_IsReusedByLaterInstances()
        {
            byte[] secret = Secret();
            byte[] blob = new MasterKeyFileProtector(_masterKeyPath).Protect(secret);

            byte[] unprotected = new MasterKeyFileProtector(_masterKeyPath).Unprotect(blob, out _);

            CollectionAssert.AreEqual(secret, unprotected,
                "A new instance must load the existing master key, not replace it and orphan stored keys.");
        }

        [TestMethod]
        public void MasterKeyFile_IsOwnerOnly_WherePermissionsAreUnixStyle()
        {
            new MasterKeyFileProtector(_masterKeyPath).Protect(Secret());

            if (!OperatingSystem.IsWindows())
            {
                Assert.AreEqual(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(_masterKeyPath));
            }
            else
            {
                Assert.Inconclusive("Unix file modes do not exist on Windows; the file inherits the profile's access control.");
            }
        }

        /// <summary>
        /// The point of the change: knowing the machine name and user name is no longer
        /// enough to decrypt what is stored.
        /// </summary>
        [TestMethod]
        public void ProtectedData_CannotBeDecryptedWithTheMachineNameKey()
        {
            byte[] blob = new MasterKeyFileProtector(_masterKeyPath).Protect(Secret());
            byte[] nonce = blob.AsSpan(0, Constants.NONCE_SIZE).ToArray();
            byte[] ciphertext = blob.AsSpan(Constants.NONCE_SIZE).ToArray();

            Assert.ThrowsException<CryptographicException>(
                () => AES.AESDecrypt(ciphertext, MasterKeyFileProtector.DeriveLegacyMachineKey(), nonce, null));
        }

        [TestMethod]
        public void Unprotect_UnderADifferentMasterKey_Throws()
        {
            byte[] blob = new MasterKeyFileProtector(_masterKeyPath).Protect(Secret());
            var otherUser = new MasterKeyFileProtector(Path.Combine(_directory, "other", "master.key"));

            Assert.ThrowsException<CryptographicException>(() => otherUser.Unprotect(blob, out _));
        }

        [TestMethod]
        public void Unprotect_DataFromTheLegacyScheme_IsReadAndFlaggedForReprotection()
        {
            byte[] secret = Secret();
            byte[] legacyBlob = ProtectWithLegacyScheme(secret);
            var protector = new MasterKeyFileProtector(_masterKeyPath);

            byte[] unprotected = protector.Unprotect(legacyBlob, out bool wasLegacy);

            CollectionAssert.AreEqual(secret, unprotected, "Existing data must stay readable after the upgrade.");
            Assert.IsTrue(wasLegacy, "The caller must be told to re-protect it.");
        }

        [TestMethod]
        public void Unprotect_TamperedData_Throws()
        {
            var protector = new MasterKeyFileProtector(_masterKeyPath);
            byte[] blob = protector.Protect(Secret());

            blob[^1] ^= 0x01;

            Assert.ThrowsException<CryptographicException>(() => protector.Unprotect(blob, out _));
        }

        [TestMethod]
        public void Unprotect_TruncatedData_Throws()
        {
            var protector = new MasterKeyFileProtector(_masterKeyPath);

            Assert.ThrowsException<CryptographicException>(() => protector.Unprotect(new byte[10], out _));
        }

        [TestMethod]
        public void CorruptMasterKeyFile_IsAnErrorNotASilentReplacement()
        {
            var protector = new MasterKeyFileProtector(_masterKeyPath);
            protector.Protect(Secret());
            File.WriteAllBytes(_masterKeyPath, new byte[5]);

            // Regenerating the key here would make every stored key permanently unreadable
            // without anyone being told why.
            Assert.ThrowsException<CryptographicException>(() => protector.Protect(Secret()));
            Assert.AreEqual(5, File.ReadAllBytes(_masterKeyPath).Length, "The corrupt file must be left for diagnosis.");
        }
    }
}
