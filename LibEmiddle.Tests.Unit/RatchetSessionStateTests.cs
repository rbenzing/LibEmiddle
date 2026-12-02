using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Messaging.Transport;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that every piece of ratchet state survives each way a session is copied: cloning,
    /// saving and loading, and export and import. A field dropped by any of them leaves a
    /// session that still looks healthy and fails later, far from the cause.
    /// </summary>
    [TestClass]
    public class RatchetSessionStateTests
    {
        /// <summary>
        /// A session in which every property holds a value different from its default, so a
        /// copy that drops a property is detectable.
        /// </summary>
        private static DoubleRatchetSession FullyPopulatedSession()
        {
            var session = new DoubleRatchetSession
            {
                SessionId = "session-under-test",
                CipherSuite = CipherSuite.HybridMlKem1024MlDsa87,
                RootKey = Sodium.GenerateRandomBytes(32),
                SenderChainKey = Sodium.GenerateRandomBytes(32),
                ReceiverChainKey = Sodium.GenerateRandomBytes(32),
                SenderRatchetKeyPair = Sodium.GenerateX25519KeyPair(),
                ReceiverRatchetPublicKey = Sodium.GenerateX25519KeyPair().PublicKey,
                PreviousReceiverRatchetPublicKey = Sodium.GenerateX25519KeyPair().PublicKey,
                SendMessageNumber = 7,
                ReceiveMessageNumber = 11,
                PreviousSendChainLength = 13,
                IsInitialized = true,
                CreationTimestamp = 1_700_000_000_000,
                Metadata = new Dictionary<string, string> { ["key"] = "value" }
            };
            session.SentMessages[3] = Sodium.GenerateRandomBytes(32);
            session.SkippedMessageKeys[new SkippedMessageKey(Sodium.GenerateX25519KeyPair().PublicKey, 5)] = Sodium.GenerateRandomBytes(32);

            return session;
        }

        private static IEnumerable<PropertyInfo> StateProperties(params string[] except) =>
            typeof(DoubleRatchetSession)
                .GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Where(p => p.CanRead && p.CanWrite && !except.Contains(p.Name));

        /// <summary>A comparable rendering of a property value, following arrays and collections.</summary>
        private static string Describe(object value) => value switch
        {
            null => "<null>",
            byte[] bytes => Convert.ToHexString(bytes),
            KeyPair keyPair => $"{Describe(keyPair.PublicKey)}/{Describe(keyPair.PrivateKey)}",
            SkippedMessageKey key => $"{Describe(key.DhPublicKey)}#{key.MessageNumber}",
            string text => text,
            IDictionary dictionary => string.Join(";", dictionary.Keys.Cast<object>()
                .Select(k => $"{Describe(k)}={Describe(dictionary[k])}").OrderBy(entry => entry, StringComparer.Ordinal)),
            _ => value.ToString()
        };

        private static void AssertSameState(DoubleRatchetSession expected, DoubleRatchetSession actual, params string[] except)
        {
            foreach (PropertyInfo property in StateProperties(except))
            {
                Assert.AreEqual(Describe(property.GetValue(expected)), Describe(property.GetValue(actual)),
                    $"{property.Name} was not carried over.");
            }
        }

        /// <summary>
        /// Guards the tests below: a property added to the session later must be given a
        /// non-default value in <see cref="FullyPopulatedSession"/>, or those tests could not
        /// tell whether it is copied.
        /// </summary>
        [TestMethod]
        public void FullyPopulatedSession_SetsEveryProperty()
        {
            var populated = FullyPopulatedSession();
            var untouched = new DoubleRatchetSession();

            foreach (PropertyInfo property in StateProperties())
            {
                Assert.AreNotEqual(Describe(property.GetValue(untouched)), Describe(property.GetValue(populated)),
                    $"{property.Name} still has its default value; set it in FullyPopulatedSession.");
            }
        }

        [TestMethod]
        public void Clone_CarriesEveryProperty()
        {
            var session = FullyPopulatedSession();

            AssertSameState(session, session.Clone());
        }

        [TestMethod]
        public void StoredForm_CarriesEveryProperty()
        {
            var session = FullyPopulatedSession();

            DoubleRatchetSession restored = DoubleRatchetSessionMapper.FromDto(
                JsonSerialization.Deserialize<DoubleRatchetSessionDto>(
                    JsonSerialization.Serialize(DoubleRatchetSessionMapper.ToDto(session))));

            // Metadata belongs to the owning chat session, which stores its own.
            AssertSameState(session, restored, except: nameof(DoubleRatchetSession.Metadata));
        }

        [TestMethod]
        public async Task SavedChatSession_KeepsItsPreviousSendChainLength()
        {
            string storagePath = Path.Combine(Path.GetTempPath(), $"LibEmiddle_RatchetState_{Guid.NewGuid():N}");
            using var cryptoProvider = new CryptoProvider();
            using var persistence = new SessionPersistenceManager(cryptoProvider, storagePath);
            var protocol = new DoubleRatchetProtocol();
            DoubleRatchetSession state = FullyPopulatedSession();
            state.SessionId = $"session-{Guid.NewGuid():N}";

            try
            {
                using var chatSession = new ChatSession(
                    state, Sodium.GenerateEd25519KeyPair().PublicKey, Sodium.GenerateEd25519KeyPair().PublicKey, protocol);
                Assert.IsTrue(await persistence.SaveChatSessionAsync(chatSession));

                using ChatSession loaded = await persistence.LoadChatSessionAsync(state.SessionId, protocol);

                Assert.IsNotNull(loaded);
                Assert.AreEqual(13u, loaded.GetCryptoSessionState().PreviousSendChainLength,
                    "Without it the next message's header tells the peer the previous chain was empty, " +
                    "and the peer discards the keys of messages still in transit.");
            }
            finally
            {
                await cryptoProvider.DeleteKeyAsync($"session:{state.SessionId}");
                Directory.Delete(storagePath, recursive: true);
            }
        }

        /// <summary>
        /// The consequence of losing the previous chain length, end to end: a message that is
        /// still in transit when the sender's session is saved and reloaded must stay readable.
        /// </summary>
        [TestMethod]
        public void MessageInTransitAcrossARatchetStep_IsStillReadable_AfterTheSenderSessionIsReloaded()
        {
            var protocol = new DoubleRatchetProtocol();
            var bobKeyPair = Sodium.GenerateX25519KeyPair();
            byte[] sharedSecret = Sodium.GenerateRandomBytes(32);
            string sessionId = $"session-{Guid.NewGuid():N}";
            var alice = protocol.InitializeSessionAsSender(sharedSecret, bobKeyPair.PublicKey, sessionId);
            var bob = protocol.InitializeSessionAsReceiver(
                sharedSecret, bobKeyPair, Sodium.GenerateX25519KeyPair().PublicKey, sessionId);

            // Alice sends two messages on her first chain; the second is delayed.
            (alice, EncryptedMessage first) = protocol.Encrypt(alice, "first");
            (alice, EncryptedMessage delayed) = protocol.Encrypt(alice, "delayed");
            (bob, _) = protocol.Decrypt(bob, first);

            // Bob replies, which makes Alice start a new chain with her next message.
            (bob, EncryptedMessage reply) = protocol.Encrypt(bob, "reply");
            (alice, _) = protocol.Decrypt(alice, reply);

            // Alice's session is saved and loaded, as it is on every restart.
            alice = DoubleRatchetSessionMapper.FromDto(DoubleRatchetSessionMapper.ToDto(alice));

            (_, EncryptedMessage onNewChain) = protocol.Encrypt(alice, "on the new chain");
            Assert.AreEqual(2u, onNewChain.PreviousChainLength);

            (bob, string newChainText) = protocol.Decrypt(bob, onNewChain);
            (_, string delayedText) = protocol.Decrypt(bob, delayed);
            Assert.AreEqual("on the new chain", newChainText);
            Assert.AreEqual("delayed", delayedText);
        }

        [TestMethod]
        public void ExportedSession_CarriesEveryProperty()
        {
            using var cryptoProvider = new CryptoProvider();
            var transport = new InMemoryMailboxTransport(cryptoProvider);
            using var exporting = new MailboxManager(Sodium.GenerateEd25519KeyPair(), transport, new DoubleRatchetProtocol(), cryptoProvider);
            using var importing = new MailboxManager(Sodium.GenerateEd25519KeyPair(), transport, new DoubleRatchetProtocol(), cryptoProvider);
            DoubleRatchetSession session = FullyPopulatedSession();
            byte[] key = Sodium.GenerateRandomBytes(32);

            // A session can only be exported once it is known to the manager, and import is
            // the way in: import the state, export it, import it elsewhere and export again.
            byte[] original = System.Text.Encoding.UTF8.GetBytes(
                JsonSerialization.Serialize(DoubleRatchetSessionMapper.ToDto(session)));
            Assert.IsTrue(exporting.ImportSession("peer", original));
            byte[] exported = exporting.ExportSession("peer", key);
            Assert.IsTrue(importing.ImportSession("peer", exported, key));

            DoubleRatchetSession roundTripped = DoubleRatchetSessionMapper.FromDto(
                JsonSerialization.Deserialize<DoubleRatchetSessionDto>(
                    System.Text.Encoding.UTF8.GetString(importing.ExportSession("peer"))));

            AssertSameState(session, roundTripped, except: nameof(DoubleRatchetSession.Metadata));
        }
    }
}
