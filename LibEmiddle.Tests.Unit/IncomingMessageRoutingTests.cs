using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.Abstractions;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Messaging.Transport;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests what a client does with messages that arrive through its transport, without the
    /// application touching them.
    /// </summary>
    [TestClass]
    public class IncomingMessageRoutingTests
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

        /// <summary>
        /// A transport whose mailbox the test fills. Everything queued is handed to the
        /// client, in order, the next time it polls.
        /// </summary>
        private sealed class Mailbox
        {
            private readonly List<MailboxMessage> _waiting = [];

            public IMailboxTransport Transport { get; }

            public Mailbox()
            {
                var transport = new Mock<IMailboxTransport>();
                transport
                    .Setup(t => t.FetchMessagesAsync(It.IsAny<byte[]>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(() =>
                    {
                        lock (_waiting)
                        {
                            var delivered = _waiting.ToList();
                            _waiting.Clear();
                            return delivered;
                        }
                    });
                transport
                    .Setup(t => t.StartListeningAsync(It.IsAny<byte[]>(), It.IsAny<int>(), It.IsAny<CancellationToken>()))
                    .Returns(Task.CompletedTask);
                transport.Setup(t => t.StopListeningAsync()).Returns(Task.CompletedTask);
                transport.Setup(t => t.SendMessageAsync(It.IsAny<MailboxMessage>())).ReturnsAsync(true);
                Transport = transport.Object;
            }

            public void Deliver(params MailboxMessage[] messages)
            {
                lock (_waiting)
                    _waiting.AddRange(messages);
            }
        }

        private static Task<LibEmiddleClient> StartClientAsync(ClientIdentityScope scope, Mailbox mailbox = null) =>
            StartClientAsync(scope, mailbox?.Transport);

        private static async Task<LibEmiddleClient> StartClientAsync(ClientIdentityScope scope, IMailboxTransport transport)
        {
            LibEmiddleClientOptions options = scope.Options();
            options.CustomTransport = transport;
            var client = new LibEmiddleClient(options);
            await client.InitializeAsync();
            return client;
        }

        private static MailboxMessage ChatMessage(LibEmiddleClient from, LibEmiddleClient to, EncryptedMessage payload) =>
            new(to.IdentityPublicKey, from.IdentityPublicKey, payload) { Type = MessageType.Chat };

        /// <summary>
        /// The key exchange message and the sender's first messages usually arrive together.
        /// The session has to exist before the first message is looked up, and the application
        /// has to be able to subscribe before the first message is delivered.
        /// </summary>
        [TestMethod]
        public async Task KeyExchangeAndMessages_ArrivingTogether_CreateTheSession_AndDeliverEveryMessageInOrder()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            var mailbox = new Mailbox();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, mailbox);

            IChatSession aliceSession = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(aliceSession);
            string[] sent = ["first", "second", "third"];
            var chatMessages = new List<MailboxMessage>();
            foreach (string text in sent)
                chatMessages.Add(ChatMessage(alice, bob, await aliceSession.EncryptAsync(text)));

            var received = new List<string>();
            var allReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            IChatSession established = null;
            bob.ChatSessionEstablished += (_, e) =>
            {
                established = e.Session;
                e.Session.MessageReceived += (_, message) =>
                {
                    lock (received)
                    {
                        received.Add(message.Message);
                        if (received.Count == sent.Length)
                            allReceived.TrySetResult();
                    }
                };
            };

            mailbox.Deliver([keyExchange, .. chatMessages]);
            Assert.IsTrue(await bob.StartListeningAsync());
            try
            {
                await allReceived.Task.WaitAsync(Timeout);
            }
            finally
            {
                await bob.StopListeningAsync();
            }

            Assert.AreEqual(aliceSession.SessionId, established.SessionId);
            CollectionAssert.AreEquivalent(sent, received);

            // The session Bob was handed works in the other direction too.
            Assert.AreEqual("reply", await alice.ProcessChatMessageAsync(await established.EncryptAsync("reply")));
        }

        /// <summary>
        /// An application written before key exchanges were routed automatically answers them
        /// itself in its MessageReceived handler. That must keep working and must not produce
        /// a second session.
        /// </summary>
        [TestMethod]
        public async Task KeyExchange_AnsweredByTheApplicationInItsHandler_IsNotAnsweredASecondTime()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            var mailbox = new Mailbox();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, mailbox);

            IChatSession aliceSession = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(aliceSession);
            MailboxMessage chat = ChatMessage(alice, bob, await aliceSession.EncryptAsync("hello"));

            int establishedEvents = 0;
            var answered = new TaskCompletionSource<IChatSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            bob.ChatSessionEstablished += (_, _) => Interlocked.Increment(ref establishedEvents);
            bob.MessageReceived += (_, e) =>
            {
                if (e.Message.Type != MessageType.KeyExchange)
                    return;

                IChatSession session = bob.ProcessKeyExchangeMessageAsync(e.Message).GetAwaiter().GetResult();
                session.MessageReceived += (_, message) => received.TrySetResult(message.Message);
                answered.TrySetResult(session);
            };

            mailbox.Deliver(keyExchange, chat);
            Assert.IsTrue(await bob.StartListeningAsync());
            try
            {
                Assert.AreEqual("hello", await received.Task.WaitAsync(Timeout));
            }
            finally
            {
                await bob.StopListeningAsync();
            }

            Assert.AreEqual(aliceSession.SessionId, (await answered.Task).SessionId);
            Assert.AreEqual(0, establishedEvents,
                "The session was handed to the application by its own call, so it is not announced as well.");
            Assert.AreEqual(1, (await bob.ListSessionsAsync()).Count(id => id == aliceSession.SessionId));
        }

        /// <summary>
        /// A key exchange message carries its handshake in metadata and has no encrypted
        /// payload. A transport must hand it over all the same, and must still refuse a
        /// message of any other type that has no payload.
        /// </summary>
        [TestMethod]
        public async Task KeyExchangeMessage_IsFetchedFromABuiltInTransport_AndAnEmptyChatMessageIsNot()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var cryptoProvider = new CryptoProvider();
            using var transport = new InMemoryMailboxTransport(cryptoProvider);
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            IChatSession aliceSession = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(aliceSession);
            var emptyChat = new MailboxMessage(bob.IdentityPublicKey, alice.IdentityPublicKey, new EncryptedMessage()) { Type = MessageType.Chat };
            var keyExchangeWithoutHandshake = new MailboxMessage(bob.IdentityPublicKey, alice.IdentityPublicKey, new EncryptedMessage()) { Type = MessageType.KeyExchange };

            Assert.IsTrue(await transport.SendMessageAsync(keyExchange));
            Assert.IsTrue(await transport.SendMessageAsync(emptyChat));
            Assert.IsTrue(await transport.SendMessageAsync(keyExchangeWithoutHandshake));
            List<MailboxMessage> fetched = await transport.FetchMessagesAsync(bob.IdentityPublicKey);

            CollectionAssert.AreEqual(new[] { keyExchange.Id }, fetched.Select(m => m.Id).ToArray());
        }

        /// <summary>
        /// The built-in transports poll their mailbox themselves once the client is listening.
        /// What they fetch has to reach the client: a message that arrives while the client is
        /// listening must be delivered, not only one that was already waiting when it started.
        /// </summary>
        [TestMethod]
        public async Task MessagesArrivingWhileListening_ThroughABuiltInTransport_AreDelivered()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var cryptoProvider = new CryptoProvider();
            // One in-memory transport shared by both clients stands in for the server.
            var transport = new InMemoryMailboxTransport(cryptoProvider);
            using LibEmiddleClient alice = await StartClientAsync(aliceScope, transport);
            using LibEmiddleClient bob = await StartClientAsync(bobScope, transport);

            string[] sent = ["first", "second"];
            var received = new List<string>();
            var allReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bob.ChatSessionEstablished += (_, e) =>
            {
                e.Session.MessageReceived += (_, message) =>
                {
                    lock (received)
                    {
                        received.Add(message.Message);
                        if (received.Count == sent.Length)
                            allReceived.TrySetResult();
                    }
                };
            };
            int rawMessages = 0;
            bob.MessageReceived += (_, _) => Interlocked.Increment(ref rawMessages);

            Assert.IsTrue(await bob.StartListeningAsync(pollingInterval: 1000));
            try
            {
                // Bob's mailbox has been polled and found empty before anything is sent.
                await Task.Delay(500);

                IChatSession aliceSession = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
                Assert.IsTrue(await transport.SendMessageAsync(alice.CreateKeyExchangeMessage(aliceSession)));
                foreach (string text in sent)
                    Assert.IsTrue(await transport.SendMessageAsync(ChatMessage(alice, bob, await aliceSession.EncryptAsync(text))));

                await allReceived.Task.WaitAsync(Timeout);
            }
            finally
            {
                await bob.StopListeningAsync();
            }

            CollectionAssert.AreEquivalent(sent, received);
            Assert.AreEqual(1 + sent.Length, rawMessages, "Each message is announced to the application once.");
        }

        [TestMethod]
        public async Task MessageProcessedByADirectCall_IsReturnedToTheCaller_AndNotAlsoRaisedAsAnEvent()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            IChatSession aliceSession = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(alice.CreateKeyExchangeMessage(aliceSession));
            int events = 0;
            bobSession.MessageReceived += (_, _) => Interlocked.Increment(ref events);

            string text = await bob.ProcessChatMessageAsync(await aliceSession.EncryptAsync("hello"));
            await Task.Delay(200); // session events are raised on another thread

            Assert.AreEqual("hello", text);
            Assert.AreEqual(0, events);
        }
    }
}
