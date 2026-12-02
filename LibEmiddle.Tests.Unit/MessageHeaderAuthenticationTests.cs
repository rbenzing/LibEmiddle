using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that a message's header is authenticated. The header travels in the clear and the
    /// receiver acts on it before it can check anything else, so a header an attacker changed
    /// must make the message fail, and must leave the session able to read the real message.
    /// </summary>
    [TestClass]
    public class MessageHeaderAuthenticationTests
    {
        private readonly DoubleRatchetProtocol _protocol = new();

        private (DoubleRatchetSession Alice, DoubleRatchetSession Bob) CreateSessions(CipherSuite suite)
        {
            var bobKeyPair = Sodium.GenerateX25519KeyPair();
            var aliceEphemeral = Sodium.GenerateX25519KeyPair();
            byte[] sharedSecret = Sodium.GenerateRandomBytes(32);
            string sessionId = $"test-session-{Guid.NewGuid():N}";

            return (
                _protocol.InitializeSessionAsSender(sharedSecret, bobKeyPair.PublicKey, sessionId, suite),
                _protocol.InitializeSessionAsReceiver(sharedSecret, bobKeyPair, aliceEphemeral.PublicKey, sessionId, suite));
        }

        private void AssertTamperedHeaderIsRejected(CipherSuite suite, Action<EncryptedMessage> tamper)
        {
            var (alice, bob) = CreateSessions(suite);
            var (_, genuine) = _protocol.Encrypt(alice, "the real message");

            EncryptedMessage tampered = genuine.Clone();
            tamper(tampered);

            Assert.ThrowsException<LibEmiddleException>(() => _protocol.Decrypt(bob, tampered),
                "A message whose header was changed in transit must not decrypt.");

            var (_, plaintext) = _protocol.Decrypt(bob, genuine);
            Assert.AreEqual("the real message", plaintext,
                "Rejecting the altered copy must leave the session able to read the genuine message.");
        }

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_WithAnAlteredMessageNumber_IsRejected(CipherSuite suite)
            => AssertTamperedHeaderIsRejected(suite, m => m.SenderMessageNumber += 1);

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_WithAnAlteredPreviousChainLength_IsRejected(CipherSuite suite)
            => AssertTamperedHeaderIsRejected(suite, m => m.PreviousChainLength += 5);

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_WithAnAlteredTimestamp_IsRejected(CipherSuite suite)
            => AssertTamperedHeaderIsRejected(suite, m => m.Timestamp -= 60_000);

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_WithAnAlteredMessageId_IsRejected(CipherSuite suite)
            => AssertTamperedHeaderIsRejected(suite, m => m.MessageId = Guid.NewGuid().ToString("N"));

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_WithAnAlteredRatchetKey_IsRejected(CipherSuite suite)
            => AssertTamperedHeaderIsRejected(suite, m => m.SenderDHKey = Sodium.GenerateX25519KeyPair().PublicKey);

        /// <summary>
        /// The attack unauthenticated headers allowed: lowering the message number of the
        /// message the receiver expects next. The key still matched, so the message decrypted,
        /// but the receiver's counter moved backwards while its chain moved forwards, and no
        /// later message in the session could be read.
        /// </summary>
        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void LoweringAMessageNumber_CannotDesynchronizeTheSession(CipherSuite suite)
        {
            var (alice, bob) = CreateSessions(suite);

            EncryptedMessage[] sent = new EncryptedMessage[4];
            for (int i = 0; i < sent.Length; i++)
                (alice, sent[i]) = _protocol.Encrypt(alice, $"message {i}");

            (bob, _) = _protocol.Decrypt(bob, sent[0]);
            (bob, _) = _protocol.Decrypt(bob, sent[1]);

            EncryptedMessage rewound = sent[2].Clone();
            rewound.SenderMessageNumber = 0;
            Assert.ThrowsException<LibEmiddleException>(() => _protocol.Decrypt(bob, rewound));

            (bob, string third) = _protocol.Decrypt(bob, sent[2]);
            (_, string fourth) = _protocol.Decrypt(bob, sent[3]);
            Assert.AreEqual("message 2", third);
            Assert.AreEqual("message 3", fourth);
        }

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_ForAnotherSession_IsRejectedEvenIfRelabelled(CipherSuite suite)
        {

            // Two sessions with identical keys but different session IDs: only the session ID
            // inside the authenticated header tells their messages apart.
            var bobKeyPair = Sodium.GenerateX25519KeyPair();
            byte[] ephemeral = Sodium.GenerateX25519KeyPair().PublicKey;
            byte[] sharedSecret = Sodium.GenerateRandomBytes(32);
            var alice = _protocol.InitializeSessionAsSender(sharedSecret, bobKeyPair.PublicKey, "session-one", suite);
            var bobOther = _protocol.InitializeSessionAsReceiver(sharedSecret, bobKeyPair, ephemeral, "session-two", suite);

            var (_, message) = _protocol.Encrypt(alice, "for session one");
            message.SessionId = "session-two";

            Assert.ThrowsException<LibEmiddleException>(() => _protocol.Decrypt(bobOther, message));
        }

        [TestMethod]
        [DataRow(CipherSuite.Classical)]
        [DataRow(CipherSuite.HybridMlKem1024MlDsa87)]
        public void Message_SurvivesItsWireFormats_WithTheHeaderIntact(CipherSuite suite)
        {
            var (alice, bob) = CreateSessions(suite);
            var (_, message) = _protocol.Encrypt(alice, "over the wire");

            EncryptedMessage fromJson = EncryptedMessage.FromJson(message.ToJson());
            EncryptedMessage fromSerializer = JsonSerialization.Deserialize<EncryptedMessage>(JsonSerialization.Serialize(message));

            Assert.AreEqual("over the wire", _protocol.Decrypt(bob, fromJson).Item2);
            Assert.AreEqual("over the wire", _protocol.Decrypt(bob, fromSerializer).Item2);
        }
    }
}
