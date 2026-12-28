using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.Abstractions;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.KeyManagement;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests session establishment between two independent clients using only what one client
    /// publishes and what travels between them: a public key bundle one way, a key exchange
    /// message and encrypted messages the other.
    /// </summary>
    [TestClass]
    public class ClientKeyExchangeTests
    {
        private static async Task<LibEmiddleClient> StartClientAsync(ClientIdentityScope scope, KeyExchangeMode mode = KeyExchangeMode.Classical)
        {
            var client = new LibEmiddleClient(scope.Options(mode));
            await client.InitializeAsync();
            return client;
        }

        /// <summary>
        /// Alice opens a session from Bob's published bundle and returns the key exchange
        /// message she would send him.
        /// </summary>
        private static async Task<(IChatSession Session, MailboxMessage KeyExchange)> OpenSessionAsync(
            LibEmiddleClient alice, LibEmiddleClient bob, X3DHPublicBundle bobBundle)
        {
            IChatSession session = await alice.CreateChatSessionAsync(bobBundle);
            MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(session);

            CollectionAssert.AreEqual(bob.IdentityPublicKey, keyExchange.RecipientKey);
            return (session, keyExchange);
        }

        [TestMethod]
        [DataRow(KeyExchangeMode.Classical)]
        [DataRow(KeyExchangeMode.Hybrid)]
        public async Task TwoClients_EstablishASessionFromAPublishedBundle_AndTalkBothWays(KeyExchangeMode mode)
        {
            if (mode == KeyExchangeMode.Hybrid)
                PostQuantumTestSupport.RequirePlatformSupport();

            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope, mode);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, mode);

            X3DHPublicBundle bobBundle = await bob.GetPublicKeyBundleAsync();
            var (aliceSession, keyExchange) = await OpenSessionAsync(alice, bob, bobBundle);

            IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);
            Assert.IsNotNull(bobSession, "Bob must be able to answer a handshake made against the bundle he published.");

            EncryptedMessage toBob = await aliceSession.EncryptAsync("hello Bob");
            Assert.AreEqual("hello Bob", await bob.ProcessChatMessageAsync(toBob));

            EncryptedMessage toAlice = await bobSession.EncryptAsync("hello Alice");
            Assert.AreEqual("hello Alice", await alice.ProcessChatMessageAsync(toAlice));
        }

        [TestMethod]
        public async Task PublishedBundle_IsTheSameBundleOnEveryCall()
        {
            using var scope = new ClientIdentityScope();
            using LibEmiddleClient bob = await StartClientAsync(scope);

            X3DHPublicBundle first = await bob.GetPublicKeyBundleAsync();
            X3DHPublicBundle second = await bob.GetPublicKeyBundleAsync();

            Assert.AreEqual(first.SignedPreKeyId, second.SignedPreKeyId);
            CollectionAssert.AreEqual(first.SignedPreKey, second.SignedPreKey,
                "Publishing again must not replace the prekeys peers may already be using.");
            CollectionAssert.AreEqual(first.OneTimePreKeyIds.ToList(), second.OneTimePreKeyIds.ToList());
        }

        /// <summary>
        /// A mailbox delivers messages to a client that was offline when they were sent, so
        /// the prekeys a client published must still work after it restarts.
        /// </summary>
        [TestMethod]
        [DataRow(KeyExchangeMode.Classical)]
        [DataRow(KeyExchangeMode.Hybrid)]
        public async Task KeyExchange_SentWhileTheRecipientWasOffline_IsAnsweredAfterARestart(KeyExchangeMode mode)
        {
            if (mode == KeyExchangeMode.Hybrid)
                PostQuantumTestSupport.RequirePlatformSupport();

            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope, mode);

            X3DHPublicBundle bobBundle;
            using (LibEmiddleClient bobBeforeRestart = await StartClientAsync(bobScope, mode))
            {
                bobBundle = await bobBeforeRestart.GetPublicKeyBundleAsync();
            }

            using LibEmiddleClient bob = await StartClientAsync(bobScope, mode);
            var (aliceSession, keyExchange) = await OpenSessionAsync(alice, bob, bobBundle);

            IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);
            Assert.IsNotNull(bobSession, "The restarted client must still hold the private prekeys it published.");

            EncryptedMessage toBob = await aliceSession.EncryptAsync("sent while you were away");
            Assert.AreEqual("sent while you were away", await bob.ProcessChatMessageAsync(toBob));
        }

        [TestMethod]
        public async Task PublishedBundle_NoLongerOffersAOneTimePreKeyThatHasBeenUsed()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);

            X3DHPublicBundle bobBundle = await bob.GetPublicKeyBundleAsync();
            var (aliceSession, keyExchange) = await OpenSessionAsync(alice, bob, bobBundle);
            uint usedId = ((ChatSession)aliceSession).InitialMessageData.RecipientOneTimePreKeyId.Value;
            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange));

            X3DHPublicBundle republished = await bob.GetPublicKeyBundleAsync();

            CollectionAssert.DoesNotContain(republished.OneTimePreKeyIds.ToList(), usedId,
                "A one-time prekey is refused the second time, so it must not be offered again.");
            Assert.AreEqual(republished.OneTimePreKeyIds.Count, republished.OneTimePreKeys.Count);
            using var cryptoProvider = new CryptoProvider();
            Assert.IsTrue(await new X3DHProtocol(cryptoProvider).ValidateKeyBundleAsync(republished));
        }

        /// <summary>
        /// A transport may deliver a key exchange message twice, and an attacker can replay
        /// one. Answering it again would put the session back in its initial state.
        /// </summary>
        /// <param name="withOneTimePreKey">
        /// Whether the handshake used a one-time prekey. When it did, the spent prekey also
        /// stops a second attempt; when the bundle had none left to offer, only the check for
        /// an existing session does.
        /// </param>
        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task KeyExchange_DeliveredTwice_DoesNotResetTheSession(bool withOneTimePreKey)
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            X3DHPublicBundle bobBundle = await bob.GetPublicKeyBundleAsync();
            if (!withOneTimePreKey)
            {
                bobBundle.OneTimePreKeys.Clear();
                bobBundle.OneTimePreKeyIds.Clear();
            }

            var (aliceSession, keyExchange) = await OpenSessionAsync(alice, bob, bobBundle);
            Assert.AreEqual(withOneTimePreKey, ((ChatSession)aliceSession).InitialMessageData.RecipientOneTimePreKeyId.HasValue);
            IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);
            Assert.AreEqual("one", await bob.ProcessChatMessageAsync(await aliceSession.EncryptAsync("one")));
            Assert.AreEqual("reply", await alice.ProcessChatMessageAsync(await bobSession.EncryptAsync("reply")));

            Assert.IsNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange),
                "The repeated handshake must not produce a second session.");

            Assert.AreEqual("two", await bob.ProcessChatMessageAsync(await aliceSession.EncryptAsync("two")),
                "The established session must be untouched by the repeated handshake.");
        }

        [TestMethod]
        [DataRow("LibEmiddle/v2.0", DisplayName = "protocol 2: unauthenticated message headers")]
        [DataRow("LibEmiddle/v4.0", DisplayName = "a newer major version")]
        [DataRow(null, DisplayName = "no version stated")]
        public async Task KeyExchange_ForAnotherProtocolVersion_IsRefused(string version)
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            var (_, keyExchange) = await OpenSessionAsync(alice, bob, await bob.GetPublicKeyBundleAsync());
            string genuineVersion = keyExchange.Metadata["ProtocolVersion"];

            if (version == null)
                keyExchange.Metadata.Remove("ProtocolVersion");
            else
                keyExchange.Metadata["ProtocolVersion"] = version;

            Assert.IsNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange));

            keyExchange.Metadata["ProtocolVersion"] = genuineVersion;
            Assert.AreEqual(ProtocolVersion.FULL_VERSION, genuineVersion);
            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange),
                "Refusing a handshake for its version must not use up the prekeys it names.");
        }

        /// <summary>
        /// The envelope's sender key is set by whoever delivers the message, and the handshake
        /// does not cover it. A session filed under it would answer to a peer who had no part
        /// in the handshake: here, what Alice sends to Bob would be encrypted to Mallory.
        /// </summary>
        [TestMethod]
        [DataRow(KeyExchangeMode.Classical)]
        [DataRow(KeyExchangeMode.Hybrid)]
        public async Task KeyExchange_WhoseEnvelopeNamesAnotherSender_IsRefused(KeyExchangeMode mode)
        {
            if (mode == KeyExchangeMode.Hybrid)
                PostQuantumTestSupport.RequirePlatformSupport();

            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var malloryScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope, mode);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, mode);
            using LibEmiddleClient mallory = await StartClientAsync(malloryScope, mode);

            var (_, keyExchange) = await OpenSessionAsync(mallory, alice, await alice.GetPublicKeyBundleAsync());
            byte[] mallorysKey = keyExchange.SenderKey;
            keyExchange.SenderKey = bob.IdentityPublicKey;

            Assert.IsNull(await alice.ProcessKeyExchangeMessageAsync(keyExchange),
                "Mallory's handshake must not create a session filed under Bob.");

            keyExchange.SenderKey = mallorysKey;
            Assert.IsNotNull(await alice.ProcessKeyExchangeMessageAsync(keyExchange),
                "Refusing a handshake for its envelope must not use up the prekeys it names.");
        }

        /// <summary>
        /// Anyone can name Bob's public key as their own in a handshake. They cannot send a
        /// message that decrypts, but the session it creates must not get in the way of the
        /// real one.
        /// </summary>
        private static async Task<IChatSession> ForgeHandshakeClaimingAsync(
            LibEmiddleClient claimed, LibEmiddleClient mallory, LibEmiddleClient victim)
        {
            IChatSession session = await mallory.CreateChatSessionAsync(await victim.GetPublicKeyBundleAsync());
            MailboxMessage keyExchange = mallory.CreateKeyExchangeMessage(session);
            keyExchange.SenderKey = claimed.IdentityPublicKey;
            keyExchange.Metadata["SenderIdentityKey"] = Convert.ToBase64String(claimed.IdentityPublicKey);

            IChatSession forged = await victim.ProcessKeyExchangeMessageAsync(keyExchange);
            Assert.IsNotNull(forged, "Nothing in the handshake shows that it is not from the peer it names.");
            return forged;
        }

        [TestMethod]
        [DataRow(KeyExchangeMode.Classical)]
        [DataRow(KeyExchangeMode.Hybrid)]
        public async Task ForgedHandshakeClaimingAPeer_DoesNotStopThatPeersMessages(KeyExchangeMode mode)
        {
            if (mode == KeyExchangeMode.Hybrid)
                PostQuantumTestSupport.RequirePlatformSupport();

            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var malloryScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope, mode);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, mode);
            using LibEmiddleClient mallory = await StartClientAsync(malloryScope, mode);

            var (bobSession, keyExchange) = await OpenSessionAsync(bob, alice, await alice.GetPublicKeyBundleAsync());
            Assert.IsNotNull(await alice.ProcessKeyExchangeMessageAsync(keyExchange));
            Assert.AreEqual("one", await alice.ProcessChatMessageAsync(await bobSession.EncryptAsync("one")));

            await ForgeHandshakeClaimingAsync(bob, mallory, alice);

            Assert.AreEqual("two", await alice.ProcessChatMessageAsync(await bobSession.EncryptAsync("two")));
        }

        [TestMethod]
        public async Task ForgedHandshakeClaimingAPeer_IsNotUsedToSendToThatPeer()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var malloryScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            using LibEmiddleClient mallory = await StartClientAsync(malloryScope);

            // Alice has Bob's bundle but no session with him.
            IChatSession earlier = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            Assert.IsTrue(await alice.DeleteSessionAsync(earlier.SessionId));

            IChatSession forged = await ForgeHandshakeClaimingAsync(bob, mallory, alice);

            EncryptedMessage toBob = await alice.SendChatMessageAsync(bob.IdentityPublicKey, "for Bob");

            Assert.AreNotEqual(forged.SessionId, toBob.SessionId);
            MailboxMessage opening = alice.CreateKeyExchangeMessage(await alice.GetChatSessionAsync(toBob.SessionId));
            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(opening));
            Assert.AreEqual("for Bob", await bob.ProcessChatMessageAsync(toBob));
        }

        [TestMethod]
        [DataRow(null, DisplayName = "no session named")]
        [DataRow("chat-0123456789abcdef", DisplayName = "a session this client does not have")]
        public async Task ChatMessage_ForNoKnownSession_IsRejected(string sessionId)
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            var (session, keyExchange) = await OpenSessionAsync(alice, bob, await bob.GetPublicKeyBundleAsync());
            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange));

            EncryptedMessage message = await session.EncryptAsync("hello");
            message.SessionId = sessionId;

            Assert.IsNull(await bob.ProcessChatMessageAsync(message));
        }

        /// <summary>
        /// A client restarted with a different key exchange mode cannot publish the bundle it
        /// stored before: that bundle belongs to the other cipher suite.
        /// </summary>
        [TestMethod]
        public async Task PublishedBundle_AfterTheKeyExchangeModeChanges_IsReplacedByOneOfTheNewSuite()
        {
            PostQuantumTestSupport.RequirePlatformSupport();
            using var scope = new ClientIdentityScope();

            X3DHPublicBundle classicalBundle;
            using (LibEmiddleClient classical = await StartClientAsync(scope, KeyExchangeMode.Classical))
            {
                classicalBundle = await classical.GetPublicKeyBundleAsync();
            }

            using LibEmiddleClient hybrid = await StartClientAsync(scope, KeyExchangeMode.Hybrid);
            X3DHPublicBundle hybridBundle = await hybrid.GetPublicKeyBundleAsync();

            Assert.AreEqual(CipherSuite.Classical, classicalBundle.CipherSuite);
            Assert.AreEqual(CipherSuite.HybridMlKem1024MlDsa87, hybridBundle.CipherSuite);
            CollectionAssert.AreEqual(classicalBundle.IdentityKey, hybridBundle.IdentityKey);
        }

        /// <summary>
        /// A one-time prekey protects its handshake only once its private key is gone. The
        /// copy in key storage must go too, or stealing the stored bundle later would still
        /// expose the handshake.
        /// </summary>
        [TestMethod]
        public async Task UsedOneTimePreKey_IsNoLongerHeldInKeyStorage()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            using var store = new CryptoProvider();
            string storedBundleId = $"libemiddle:prekeys:{Convert.ToHexString(bob.IdentityPublicKey)}";
            byte[] bobIdentityPrivateKey = await store.RetrieveKeyAsync(bobScope.PrivateKeyId);

            X3DHPublicBundle bobBundle = await bob.GetPublicKeyBundleAsync();
            var (aliceSession, keyExchange) = await OpenSessionAsync(alice, bob, bobBundle);
            uint usedId = ((ChatSession)aliceSession).InitialMessageData.RecipientOneTimePreKeyId.Value;

            X3DHKeyBundle before = LocalKeyBundleSerializer.Deserialize(
                await new CryptoProvider().RetrieveKeyAsync(storedBundleId), bobIdentityPrivateKey).Value.Current;
            Assert.IsNotNull(before.GetOneTimePreKeyPrivate(usedId), "The prekey is stored until it is used.");

            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(keyExchange));

            X3DHKeyBundle after = LocalKeyBundleSerializer.Deserialize(
                await new CryptoProvider().RetrieveKeyAsync(storedBundleId), bobIdentityPrivateKey).Value.Current;
            CollectionAssert.DoesNotContain(after.OneTimePreKeyIds, usedId);
            Assert.AreEqual(before.OneTimePreKeyIds.Count - 1, after.OneTimePreKeyIds.Count,
                "Only the used prekey is removed.");
        }

        [TestMethod]
        public async Task KeyExchange_ForABundleThisClientNeverPublished_IsRefused()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var strangerScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            using LibEmiddleClient stranger = await StartClientAsync(strangerScope);

            X3DHPublicBundle strangerBundle = await stranger.GetPublicKeyBundleAsync();
            await bob.GetPublicKeyBundleAsync();
            IChatSession session = await alice.CreateChatSessionAsync(strangerBundle);

            Assert.IsNull(await bob.ProcessKeyExchangeMessageAsync(alice.CreateKeyExchangeMessage(session)));
        }
    }
}
