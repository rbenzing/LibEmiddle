using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests what happens to handshakes that were made against a key bundle the client has
    /// since replaced. A peer may fetch a bundle and send its key exchange message days before
    /// it is delivered, so the replaced bundle stays answerable for a limited time.
    /// </summary>
    [TestClass]
    public class KeyBundleReplacementTests
    {
        private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        private const long OneMinuteMs = 60_000;

        // ---------------------------------------------------------------
        // Through the client
        // ---------------------------------------------------------------

        [TestMethod]
        [DataRow(false, DisplayName = "same run")]
        [DataRow(true, DisplayName = "after a restart")]
        public async Task KeyExchange_AgainstABundleThatWasSinceReplaced_IsStillAnswered(bool restart)
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var alice = new LibEmiddleClient(aliceScope.Options());
            await alice.InitializeAsync();
            var bob = new LibEmiddleClient(bobScope.Options());
            try
            {
                await bob.InitializeAsync();
                X3DHPublicBundle oldBundle = await bob.GetPublicKeyBundleAsync();
                IChatSession aliceSession = await alice.CreateChatSessionAsync(oldBundle);
                MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(aliceSession);

                await bob.CreateLocalKeyBundleAsync();
                X3DHPublicBundle newBundle = await bob.GetPublicKeyBundleAsync();
                Assert.AreNotEqual(oldBundle.SignedPreKeyId, newBundle.SignedPreKeyId, "The replacement is what is published now.");

                if (restart)
                {
                    bob.Dispose();
                    bob = new LibEmiddleClient(bobScope.Options());
                    await bob.InitializeAsync();
                }

                IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);
                Assert.IsNotNull(bobSession, "A handshake already on its way must not be lost because the bundle was replaced.");

                Assert.AreEqual("hello", await bob.ProcessChatMessageAsync(await aliceSession.EncryptAsync("hello")));
                Assert.AreEqual("hi", await alice.ProcessChatMessageAsync(await bobSession.EncryptAsync("hi")));
            }
            finally
            {
                bob.Dispose();
            }
        }

        // ---------------------------------------------------------------
        // Through the session manager, where a bundle's age can be set
        // ---------------------------------------------------------------

        private sealed class Party : IDisposable
        {
            private readonly string _storagePath = Path.Combine(Path.GetTempPath(), $"LibEmiddle_Bundles_{Guid.NewGuid():N}");

            public CryptoProvider Crypto { get; } = new();
            public X3DHProtocol X3dh { get; }
            public KeyPair Identity { get; } = Sodium.GenerateEd25519KeyPair();

            public Party() => X3dh = new X3DHProtocol(Crypto);

            /// <summary>A session manager for this identity; each call is a "restart".</summary>
            public SessionManager StartSessionManager() =>
                new(Crypto, X3dh, new DoubleRatchetProtocol(), Identity, _storagePath);

            /// <summary>A key exchange message from a new peer, made against <paramref name="bundle"/>.</summary>
            public async Task<MailboxMessage> HandshakeAgainstAsync(X3DHPublicBundle bundle)
            {
                KeyPair peer = Sodium.GenerateEd25519KeyPair();
                var result = await X3dh.InitiateSessionAsSenderAsync(bundle, peer);
                return new ProtocolAdapter(X3dh, new DoubleRatchetProtocol(), Crypto)
                    .CreateKeyExchangeMessage(result.MessageDataToSend, Identity.PublicKey, peer.PublicKey);
            }

            public void Dispose()
            {
                Crypto.Dispose();
                if (Directory.Exists(_storagePath))
                    Directory.Delete(_storagePath, recursive: true);
            }
        }

        [TestMethod]
        public async Task ReplacedBundle_PastItsRetention_IsNoLongerAnswered_AndItsPrivateKeysAreDestroyed()
        {
            using var bob = new Party();
            using SessionManager sessions = bob.StartSessionManager();
            X3DHKeyBundle oldBundle = await sessions.CreateLocalKeyBundleAsync();
            MailboxMessage keyExchange = await bob.HandshakeAgainstAsync(oldBundle.ToPublicBundle());

            // The bundle was created longer ago than a retired bundle is kept.
            oldBundle.CreationTimestamp = Now - Constants.RETIRED_PREKEY_RETENTION_MS - OneMinuteMs;
            await sessions.CreateLocalKeyBundleAsync();

            Assert.IsNull(await sessions.ProcessKeyExchangeMessageAsync(keyExchange));
            Assert.IsNull(oldBundle.GetSignedPreKeyPrivate(),
                "Once no legitimate handshake against a bundle can still arrive, its private keys must not be kept.");
        }

        [TestMethod]
        public async Task ReplacedBundle_JustInsideItsRetention_IsStillAnswered()
        {
            using var bob = new Party();
            using SessionManager sessions = bob.StartSessionManager();
            X3DHKeyBundle oldBundle = await sessions.CreateLocalKeyBundleAsync();
            MailboxMessage keyExchange = await bob.HandshakeAgainstAsync(oldBundle.ToPublicBundle());

            oldBundle.CreationTimestamp = Now - Constants.RETIRED_PREKEY_RETENTION_MS + OneMinuteMs;
            await sessions.CreateLocalKeyBundleAsync();

            Assert.IsNotNull(await sessions.ProcessKeyExchangeMessageAsync(keyExchange));
        }

        /// <summary>
        /// Peers refuse a bundle older than seven days, so a client that kept publishing the
        /// same bundle would become unreachable. It is replaced a day before that.
        /// </summary>
        [TestMethod]
        public async Task PublishedBundle_DueForRotation_IsReplaced_AndHandshakesAgainstTheOldOneAreStillAnswered()
        {
            using var bob = new Party();
            using SessionManager sessions = bob.StartSessionManager();
            X3DHPublicBundle published = await sessions.GetLocalPublicKeyBundleAsync();
            MailboxMessage keyExchange = await bob.HandshakeAgainstAsync(published);
            X3DHKeyBundle current = await sessions.GetLocalKeyBundleAsync();

            current.CreationTimestamp = Now - Constants.SIGNED_PREKEY_ROTATION_MS - OneMinuteMs;
            X3DHPublicBundle republished = await sessions.GetLocalPublicKeyBundleAsync();

            Assert.AreNotEqual(published.SignedPreKeyId, republished.SignedPreKeyId);
            Assert.IsTrue(await bob.X3dh.ValidateKeyBundleAsync(republished), "The replacement must be one a peer accepts.");
            Assert.IsNotNull(await sessions.ProcessKeyExchangeMessageAsync(keyExchange));
        }

        [TestMethod]
        public async Task PublishedBundle_NotYetDueForRotation_IsKept()
        {
            using var bob = new Party();
            using SessionManager sessions = bob.StartSessionManager();
            X3DHPublicBundle published = await sessions.GetLocalPublicKeyBundleAsync();
            X3DHKeyBundle current = await sessions.GetLocalKeyBundleAsync();

            current.CreationTimestamp = Now - Constants.SIGNED_PREKEY_ROTATION_MS + OneMinuteMs;

            Assert.AreEqual(published.SignedPreKeyId, (await sessions.GetLocalPublicKeyBundleAsync()).SignedPreKeyId);
        }

        /// <summary>
        /// A client that was switched off for longer than a bundle may be published finds a
        /// stored bundle it can no longer publish. Handshakes made while it was still valid
        /// may be waiting, so it is retired, not thrown away.
        /// </summary>
        [TestMethod]
        public async Task StoredBundle_TooOldToPublishAfterARestart_IsRetired_AndStillAnswered()
        {
            using var bob = new Party();
            MailboxMessage keyExchange;
            uint oldSignedPreKeyId;
            using (SessionManager beforeRestart = bob.StartSessionManager())
            {
                X3DHKeyBundle bundle = await beforeRestart.CreateLocalKeyBundleAsync();
                oldSignedPreKeyId = bundle.SignedPreKeyId;
                keyExchange = await bob.HandshakeAgainstAsync(bundle.ToPublicBundle());

                // Eight days old: past what a peer accepts, inside what is still answered.
                bundle.CreationTimestamp = Now - Constants.SIGNED_PREKEY_MAX_AGE_MS - 24 * 60 * OneMinuteMs;
                await beforeRestart.RegisterLocalKeyBundleAsync(bundle); // stores the bundle again
            }

            using SessionManager afterRestart = bob.StartSessionManager();

            Assert.IsNull(await afterRestart.GetLocalKeyBundleAsync(), "A bundle peers would refuse is not the published bundle.");
            Assert.AreNotEqual(oldSignedPreKeyId, (await afterRestart.GetLocalPublicKeyBundleAsync()).SignedPreKeyId);
            Assert.IsNotNull(await afterRestart.ProcessKeyExchangeMessageAsync(keyExchange));
        }

        [TestMethod]
        public async Task ReplacingTheBundleRepeatedly_KeepsABoundedNumberOfRetiredBundles()
        {
            using var bob = new Party();
            using SessionManager sessions = bob.StartSessionManager();
            X3DHKeyBundle first = await sessions.CreateLocalKeyBundleAsync();
            MailboxMessage keyExchange = await bob.HandshakeAgainstAsync(first.ToPublicBundle());

            for (int i = 0; i < 12; i++)
                await sessions.CreateLocalKeyBundleAsync(numOneTimeKeys: 1);

            Assert.IsNull(await sessions.ProcessKeyExchangeMessageAsync(keyExchange),
                "The oldest retired bundles are dropped once more than the cap have accumulated.");
            Assert.IsNull(first.GetSignedPreKeyPrivate());
        }
    }
}
