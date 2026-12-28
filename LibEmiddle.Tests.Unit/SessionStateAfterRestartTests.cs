using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LibEmiddle.API;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.Messaging.Group;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests that a restarted client carries a conversation on from where it stopped. A session
    /// that comes back with an earlier state derives message keys it has already used.
    /// </summary>
    [TestClass]
    public class SessionStateAfterRestartTests
    {
        private static async Task<LibEmiddleClient> StartClientAsync(LibEmiddleClientOptions options)
        {
            var client = new LibEmiddleClient(options);
            await client.InitializeAsync();
            return client;
        }

        private static Task<LibEmiddleClient> StartClientAsync(ClientIdentityScope scope) =>
            StartClientAsync(scope.Options());

        /// <summary>
        /// Copies what travels on the wire. Disposing a session wipes its message history,
        /// which holds the objects it returned.
        /// </summary>
        private static EncryptedMessage OnTheWire(EncryptedMessage message) => new()
        {
            SessionId = message.SessionId,
            MessageId = message.MessageId,
            Timestamp = message.Timestamp,
            SenderMessageNumber = message.SenderMessageNumber,
            PreviousChainLength = message.PreviousChainLength,
            SenderDHKey = message.SenderDHKey!.ToArray(),
            SenderIdentityKey = message.SenderIdentityKey?.ToArray(),
            Ciphertext = message.Ciphertext!.ToArray(),
            Nonce = message.Nonce!.ToArray()
        };

        private static async Task<EncryptedMessage> EncryptAsync(IChatSession session, string text) =>
            OnTheWire((await session.EncryptAsync(text))!);

        /// <summary>Alice opens a session with Bob and he answers the handshake.</summary>
        private static async Task<string> ConnectAsync(LibEmiddleClient alice, LibEmiddleClient bob)
        {
            IChatSession session = await alice.CreateChatSessionAsync(await bob.GetPublicKeyBundleAsync());
            Assert.IsNotNull(await bob.ProcessKeyExchangeMessageAsync(alice.CreateKeyExchangeMessage(session)));
            return session.SessionId;
        }

        [TestMethod]
        public async Task ASender_AfterARestart_UsesANewMessageKey()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient bob = await StartClientAsync(bobScope);

            string sessionId;
            EncryptedMessage first;
            using (LibEmiddleClient alice = await StartClientAsync(aliceScope))
            {
                sessionId = await ConnectAsync(alice, bob);
                first = await EncryptAsync(await alice.GetChatSessionAsync(sessionId), "first");
            }

            using LibEmiddleClient restarted = await StartClientAsync(aliceScope);
            EncryptedMessage second = await EncryptAsync(await restarted.GetChatSessionAsync(sessionId), "second");

            Assert.AreEqual(first.SenderMessageNumber + 1, second.SenderMessageNumber);
            Assert.AreEqual("first", await bob.ProcessChatMessageAsync(first));
            Assert.AreEqual("second", await bob.ProcessChatMessageAsync(second));
        }

        [TestMethod]
        public async Task BothSides_AfterRestarting_CarryTheConversationOn()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();

            string sessionId;
            EncryptedMessage fromAlice;
            using (LibEmiddleClient alice = await StartClientAsync(aliceScope))
            using (LibEmiddleClient bob = await StartClientAsync(bobScope))
            {
                sessionId = await ConnectAsync(alice, bob);
                fromAlice = await EncryptAsync(await alice.GetChatSessionAsync(sessionId), "one");
                Assert.AreEqual("one", await bob.ProcessChatMessageAsync(fromAlice));
                EncryptedMessage reply = await EncryptAsync(await bob.GetChatSessionAsync(sessionId), "two");
                Assert.AreEqual("two", await alice.ProcessChatMessageAsync(reply));
            }

            using LibEmiddleClient aliceAgain = await StartClientAsync(aliceScope);
            using LibEmiddleClient bobAgain = await StartClientAsync(bobScope);

            EncryptedMessage three = await EncryptAsync(await aliceAgain.GetChatSessionAsync(sessionId), "three");
            Assert.AreEqual("three", await bobAgain.ProcessChatMessageAsync(three));
            EncryptedMessage four = await EncryptAsync(await bobAgain.GetChatSessionAsync(sessionId), "four");
            Assert.AreEqual("four", await aliceAgain.ProcessChatMessageAsync(four));

            Assert.IsNull(await bobAgain.ProcessChatMessageAsync(fromAlice), "A message read before the restart must not be read again.");
        }

        [TestMethod]
        public async Task WhenTheStateCannotBeSaved_NothingIsEncrypted()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            string sessionId = await ConnectAsync(alice, bob);
            IChatSession session = await alice.GetChatSessionAsync(sessionId);

            // A directory where the session file belongs makes every write fail.
            string file = Directory.GetFiles(aliceScope.Options().SessionStoragePath!, "*.session").Single();
            File.Delete(file);
            Directory.CreateDirectory(file);

            var ex = await Assert.ThrowsExactlyAsync<LibEmiddleException>(() => session.EncryptAsync("lost"));
            Assert.AreEqual(LibEmiddleErrorCode.StorageError, ex.ErrorCode);

            Directory.Delete(file);
            EncryptedMessage next = await EncryptAsync(session, "kept");
            Assert.AreEqual(0u, next.SenderMessageNumber, "The failed call must not have advanced the session.");
            Assert.AreEqual("kept", await bob.ProcessChatMessageAsync(next));
        }

        [TestMethod]
        public async Task TwoIdentitiesSharingOneStorageDirectory_KeepTheirOwnSessions()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            LibEmiddleClientOptions bobOptions = bobScope.Options();
            bobOptions.SessionStoragePath = aliceScope.Options().SessionStoragePath;

            string sessionId;
            using (LibEmiddleClient alice = await StartClientAsync(aliceScope))
            using (LibEmiddleClient bob = await StartClientAsync(bobOptions))
            {
                sessionId = await ConnectAsync(alice, bob);
                var hello = await EncryptAsync(await alice.GetChatSessionAsync(sessionId), "hello");
                Assert.AreEqual("hello", await bob.ProcessChatMessageAsync(hello));
            }

            using LibEmiddleClient aliceAgain = await StartClientAsync(aliceScope);
            using LibEmiddleClient bobAgain = await StartClientAsync(bobOptions);

            EncryptedMessage again = await EncryptAsync(await aliceAgain.GetChatSessionAsync(sessionId), "again");
            Assert.AreEqual("again", await bobAgain.ProcessChatMessageAsync(again));
            Assert.AreEqual(1, (await aliceAgain.ListSessionsAsync()).Count(id => id == sessionId));
        }

        [TestMethod]
        public async Task ASessionStoredByAnEarlierVersion_IsStillLoaded_OnlyByItsOwner()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using var strangerScope = new ClientIdentityScope();
            string storage = aliceScope.Options().SessionStoragePath!;
            LibEmiddleClientOptions strangerOptions = strangerScope.Options();
            strangerOptions.SessionStoragePath = storage;

            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            string sessionId;
            using (LibEmiddleClient alice = await StartClientAsync(aliceScope))
            {
                sessionId = await ConnectAsync(alice, bob);

                // Without an owner, the persistence manager names files and keys as 3.1.3 did.
                using var crypto = new CryptoProvider();
                using var earlierVersion = new SessionPersistenceManager(crypto, storage);
                Assert.IsTrue(await earlierVersion.SaveChatSessionAsync(await alice.GetChatSessionAsync(sessionId)));
                foreach (string file in Directory.GetFiles(storage, "*.*.session"))
                    File.Delete(file);
            }

            using (LibEmiddleClient stranger = await StartClientAsync(strangerOptions))
            {
                await Assert.ThrowsExactlyAsync<KeyNotFoundException>(() => stranger.GetChatSessionAsync(sessionId));
            }

            using LibEmiddleClient restarted = await StartClientAsync(aliceScope);
            CollectionAssert.Contains(await restarted.ListSessionsAsync(), sessionId);
            EncryptedMessage message = await EncryptAsync(await restarted.GetChatSessionAsync(sessionId), "hello");
            Assert.AreEqual("hello", await bob.ProcessChatMessageAsync(message));

            Assert.AreEqual(1, Directory.GetFiles(storage, "*.session").Length, "The old file must not be left behind.");
        }

        [TestMethod]
        public async Task ADeletedSession_StaysDeleted()
        {
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);
            using LibEmiddleClient bob = await StartClientAsync(bobScope);
            string sessionId = await ConnectAsync(alice, bob);
            IChatSession session = await alice.GetChatSessionAsync(sessionId);

            Assert.IsTrue(await alice.DeleteSessionAsync(sessionId));
            await session.EncryptAsync("still in the application's hand");

            CollectionAssert.DoesNotContain(await alice.ListSessionsAsync(), sessionId);
        }

        [TestMethod]
        [DataRow("team")]
        [DataRow("team-red-7")]
        public async Task AGroup_AfterARestart_KeepsItsIdMembersAndPosition(string groupName)
        {
            string groupId = $"{groupName}-{Guid.NewGuid():N}";
            using var aliceScope = new ClientIdentityScope();
            byte[] member = Sodium.GenerateEd25519KeyPair().PublicKey!;
            byte[] removed = Sodium.GenerateEd25519KeyPair().PublicKey!;

            string sessionId;
            EncryptedGroupMessage first;
            using (LibEmiddleClient alice = await StartClientAsync(aliceScope))
            {
                var group = (GroupSession)await alice.CreateGroupAsync(groupId, "Team");
                sessionId = group.SessionId;
                await group.AddMemberAsync(member);
                await group.AddMemberAsync(removed);
                await group.RemoveMemberAsync(removed);
                first = (await alice.SendGroupMessageAsync(groupId, "first"))!;
            }

            for (int restart = 1; restart <= 2; restart++)
            {
                using LibEmiddleClient restarted = await StartClientAsync(aliceScope);
                var group = (GroupSession)await restarted.GetGroupAsync(groupId);

                Assert.AreEqual(sessionId, group.SessionId);
                Assert.AreEqual(2, (await group.GetMembersAsync()).Count);
                Assert.IsNotNull(await group.GetMemberAsync(member));

                EncryptedGroupMessage next = (await restarted.SendGroupMessageAsync(groupId, "next"))!;
                Assert.AreEqual(first.RotationEpoch, next.RotationEpoch);
                StringAssert.StartsWith(next.MessageId, $"iter:{restart}:");
                Assert.AreEqual(1, (await restarted.ListSessionsAsync()).Count(id => id!.StartsWith($"group-{groupId}-")));
            }
        }

        [TestMethod]
        public async Task AGroupMember_AfterARestart_StillReadsAndStillRejectsReplays()
        {
            string groupId = $"club-{Guid.NewGuid():N}";
            using var aliceScope = new ClientIdentityScope();
            using var bobScope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(aliceScope);

            var group = (GroupSession)await alice.CreateGroupAsync(groupId, "Club");
            await alice.SendGroupMessageAsync(groupId, "before Bob");
            await alice.SendGroupMessageAsync(groupId, "also before Bob");

            EncryptedGroupMessage first;
            using (LibEmiddleClient bob = await StartClientAsync(bobScope))
            {
                await group.AddMemberAsync(bob.IdentityPublicKey);
                await bob.JoinGroupAsync(group.CreateDistributionMessage());
                first = (await alice.SendGroupMessageAsync(groupId, "first"))!;
                Assert.AreEqual("first", await bob.ProcessGroupMessageAsync(first));
            }

            EncryptedGroupMessage second = (await alice.SendGroupMessageAsync(groupId, "second"))!;
            using LibEmiddleClient bobAgain = await StartClientAsync(bobScope);

            Assert.AreEqual("second", await bobAgain.ProcessGroupMessageAsync(second));
            Assert.IsNull(await bobAgain.ProcessGroupMessageAsync(first), "A message read before the restart must not be read again.");
        }

        [TestMethod]
        public async Task AGroup_IsFoundPastSessionFilesThatCannotBeRead()
        {
            string groupId = $"shared-{Guid.NewGuid():N}";
            using var scope = new ClientIdentityScope();
            using LibEmiddleClient alice = await StartClientAsync(scope);
            string sessionId = (await alice.CreateGroupAsync(groupId, "Shared")).SessionId;

            // Files under the same group ID that this identity cannot read, as another identity
            // sharing the directory could have left with an earlier version. Several, so that
            // some are listed before the real one.
            for (int i = 0; i < 16; i++)
            {
                string other = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"group-{groupId}-{i:x32}"))
                    .Replace('+', '-').Replace('/', '_').TrimEnd('=');
                File.WriteAllBytes(Path.Combine(scope.Options().SessionStoragePath!, $"{other}.session"), [1, 0, 0, 0, 0]);
            }

            using LibEmiddleClient restarted = await StartClientAsync(scope);

            Assert.AreEqual(sessionId, (await restarted.GetGroupAsync(groupId)).SessionId);
        }
    }
}
