using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LibEmiddle.Core;
using LibEmiddle.KeyManagement;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that one key store can be used from many threads at once. A client shares a single
    /// store between its sessions, devices and identity, which all read and write keys
    /// concurrently.
    /// </summary>
    [TestClass]
    public class KeyStorageConcurrencyTests
    {
        [TestMethod]
        public void ManyThreads_StoringAndReadingKeysAtOnce_LoseNothing()
        {
            string path = Path.Combine(Path.GetTempPath(), $"LibEmiddle_KeyStore_{Guid.NewGuid():N}");
            try
            {
                using var storage = new KeyStorage(path);
                const int existingCount = 32;
                byte[][] existing = Enumerable.Range(0, existingCount).Select(_ => Sodium.GenerateRandomBytes(32)).ToArray();
                for (int i = 0; i < existingCount; i++)
                    Assert.IsTrue(storage.StoreKey($"existing-{i}", existing[i]));

                // Writers keep adding keys, which grows the in-memory cache, while readers
                // look keys up in it as fast as they can.
                var added = new ConcurrentDictionary<string, byte[]>();
                Parallel.For(0, 16, worker =>
                {
                    bool writer = worker < 8;
                    for (int iteration = 0; iteration < (writer ? 60 : 20000); iteration++)
                    {
                        if (writer)
                        {
                            string keyId = $"added-{worker}-{iteration}";
                            byte[] key = Sodium.GenerateRandomBytes(32);
                            Assert.IsTrue(storage.StoreKey(keyId, key), $"{keyId} could not be stored.");
                            added[keyId] = key;
                        }
                        else
                        {
                            int index = iteration % existingCount;
                            CollectionAssert.AreEqual(existing[index], storage.RetrieveKey($"existing-{index}"));
                        }
                    }
                });

                Assert.AreEqual(8 * 60, added.Count);
                foreach (var (keyId, key) in added)
                    CollectionAssert.AreEqual(key, storage.RetrieveKey(keyId), $"{keyId} was stored but reads back differently.");
            }
            finally
            {
                if (Directory.Exists(path))
                    Directory.Delete(path, recursive: true);
            }
        }
    }
}
