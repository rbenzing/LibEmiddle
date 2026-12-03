using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that delivery and read receipts travel only inside a session established by the
    /// handshake. The mailbox manager used to invent a session for an unknown sender from a
    /// value the peer could not compute, producing receipts nobody could decrypt.
    /// </summary>
    [TestClass]
    public class MailboxReceiptSessionTests
    {
        private CryptoProvider _cryptoProvider;
        private DoubleRatchetProtocol _doubleRatchet;
        private KeyPair _myIdentity;
        private KeyPair _peerIdentity;
        private ConcurrentQueue<MailboxMessage> _sent;
        private Mock<IMailboxTransport> _transport;

        [TestInitialize]
        public void Setup()
        {
            _cryptoProvider = new CryptoProvider();
            _doubleRatchet = new DoubleRatchetProtocol();
            _myIdentity = Sodium.GenerateEd25519KeyPair();
            _peerIdentity = Sodium.GenerateEd25519KeyPair();
            _sent = new ConcurrentQueue<MailboxMessage>();

            _transport = new Mock<IMailboxTransport>();
            _transport
                .Setup(t => t.FetchMessagesAsync(It.IsAny<byte[]>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new List<MailboxMessage>());
            _transport
                .Setup(t => t.MarkMessageAsReadAsync(It.IsAny<string>()))
                .ReturnsAsync(true);
            _transport
                .Setup(t => t.SendMessageAsync(It.IsAny<MailboxMessage>()))
                .Callback<MailboxMessage>(_sent.Enqueue)
                .ReturnsAsync(true);
        }

        [TestCleanup]
        public void Cleanup()
        {
            _cryptoProvider?.Dispose();
        }

        [TestMethod]
        public async Task Receipt_ForASenderWithNoEstablishedSession_IsNotSentAndCreatesNoSession()
        {
            using var manager = new TestableMailboxManager(_myIdentity, _transport.Object, _doubleRatchet, _cryptoProvider);
            var incoming = new MailboxMessage(_myIdentity.PublicKey, _peerIdentity.PublicKey, new EncryptedMessage
            {
                Ciphertext = new byte[16],
                Nonce = new byte[12],
                SenderDHKey = new byte[32],
                MessageId = Guid.NewGuid().ToString(),
                Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                SessionId = Guid.NewGuid().ToString()
            });
            manager.AddTestMessage(incoming);

            Assert.IsTrue(await manager.MarkMessageAsReadAsync(incoming.Id));

            var statistics = manager.GetStatistics();
            Assert.AreEqual(0, statistics["activeSessions"], "A receipt must never bring a session into existence.");
            Assert.AreEqual(0, statistics["pendingOutgoingMessages"], "Nothing can be sent without an established session.");
        }

        [TestMethod]
        public async Task Receipt_ForASenderWithAnEstablishedSession_CanBeDecryptedByThatSender()
        {
            var (mySession, peerSession) = await EstablishSessionsAsync();
            using var manager = new TestableMailboxManager(_myIdentity, _transport.Object, _doubleRatchet, _cryptoProvider);
            manager.Start();

            // My first message establishes the session with the peer in the mailbox manager.
            manager.SendMessage(_peerIdentity.PublicKey, "hello", mySession);
            MailboxMessage first = await NextSentMessageAsync();
            (peerSession, string firstText) = _doubleRatchet.Decrypt(peerSession, first.EncryptedPayload);
            Assert.AreEqual("hello", firstText);

            // The peer replies; marking the reply as read triggers a read receipt.
            (peerSession, EncryptedMessage reply) = _doubleRatchet.Encrypt(peerSession, "hi back");
            var incoming = new MailboxMessage(_myIdentity.PublicKey, _peerIdentity.PublicKey, reply);
            manager.AddTestMessage(incoming);
            Assert.IsTrue(await manager.MarkMessageAsReadAsync(incoming.Id));

            MailboxMessage receipt = await NextSentMessageAsync();
            (_, string receiptText) = _doubleRatchet.Decrypt(peerSession, receipt.EncryptedPayload);

            Assert.AreEqual(MessageType.ReadReceipt, receipt.Type);
            StringAssert.Contains(receiptText, incoming.Id, "The peer must be able to read which message the receipt is for.");
            StringAssert.Contains(receiptText, "\"read\"");
        }

        private async Task<(DoubleRatchetSession Mine, DoubleRatchetSession Peer)> EstablishSessionsAsync()
        {
            var x3dh = new X3DHProtocol(_cryptoProvider);
            var adapter = new ProtocolAdapter(x3dh, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle peerBundle = await x3dh.CreateKeyBundleAsync(_peerIdentity, 2);
            string sessionId = Guid.NewGuid().ToString();

            var (mine, initialMessage) = await adapter.PrepareSenderSessionAsync(peerBundle.ToPublicBundle(), _myIdentity, sessionId);
            DoubleRatchetSession peer = await adapter.PrepareReceiverSessionAsync(initialMessage, peerBundle, sessionId);

            return (mine, peer);
        }

        private async Task<MailboxMessage> NextSentMessageAsync()
        {
            var timeout = Stopwatch.StartNew();
            MailboxMessage message;
            while (!_sent.TryDequeue(out message))
            {
                if (timeout.Elapsed > TimeSpan.FromSeconds(15))
                    Assert.Fail("The mailbox manager did not send the expected message in time.");

                await Task.Delay(50);
            }

            return message;
        }
    }
}
