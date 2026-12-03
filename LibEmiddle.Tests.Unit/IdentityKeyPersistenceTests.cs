using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that a client's identity survives restarts as a consistent key pair. The private
    /// and public key are stored separately; if they ever disagree on disk the client must
    /// follow the private key, or nothing it signs can be verified.
    /// </summary>
    [TestClass]
    public class IdentityKeyPersistenceTests
    {
        [TestMethod]
        public void Identity_IsTheSameAfterARestart()
        {
            using var scope = new ClientIdentityScope();

            byte[] first = IdentityOfNewClient(scope);
            byte[] second = IdentityOfNewClient(scope);

            CollectionAssert.AreEqual(first, second);
        }

        /// <summary>
        /// Reproduces a partially persisted identity: the stored public key belongs to some
        /// other private key. This is what an interrupted or interleaved write leaves behind.
        /// </summary>
        [TestMethod]
        public async Task Identity_WhenTheStoredPublicKeyDoesNotMatchThePrivateKey_FollowsThePrivateKeyAndRepairsTheStore()
        {
            using var scope = new ClientIdentityScope();
            byte[] original = IdentityOfNewClient(scope);
            using (var store = new CryptoProvider())
            {
                Assert.IsTrue(await store.StoreKeyAsync(scope.PublicKeyId, Sodium.GenerateEd25519KeyPair().PublicKey));
            }

            using var client = new LibEmiddleClient(scope.Options());
            await client.InitializeAsync();
            X3DHPublicBundle bundle = await client.GetPublicKeyBundleAsync(1);

            CollectionAssert.AreEqual(original, client.IdentityPublicKey,
                "The identity must be the public key of the stored private key, not whatever public key is on disk.");

            using var cryptoProvider = new CryptoProvider();
            Assert.IsTrue(await new X3DHProtocol(cryptoProvider).ValidateKeyBundleAsync(bundle),
                "What the client signs must verify under the identity it presents.");
            CollectionAssert.AreEqual(original, await cryptoProvider.RetrieveKeyAsync(scope.PublicKeyId),
                "The mismatched public key on disk must have been repaired.");
        }

        [TestMethod]
        public async Task Identity_WhenTheStoredPublicKeyIsMissing_IsRecoveredFromThePrivateKey()
        {
            using var scope = new ClientIdentityScope();
            byte[] original = IdentityOfNewClient(scope);
            using (var store = new CryptoProvider())
            {
                Assert.IsTrue(await store.DeleteKeyAsync(scope.PublicKeyId));
            }

            byte[] afterRestart = IdentityOfNewClient(scope);

            CollectionAssert.AreEqual(original, afterRestart,
                "Losing the public key file must not cost the user their identity.");
        }

        [TestMethod]
        public void GetEd25519PublicKey_ReturnsThePublicKeyOfTheKeyPair()
        {
            KeyPair keyPair = Sodium.GenerateEd25519KeyPair();

            CollectionAssert.AreEqual(keyPair.PublicKey, Sodium.GetEd25519PublicKey(keyPair.PrivateKey));
        }

        private static byte[] IdentityOfNewClient(ClientIdentityScope scope)
        {
            using var client = new LibEmiddleClient(scope.Options());
            return client.IdentityPublicKey;
        }
    }
}
