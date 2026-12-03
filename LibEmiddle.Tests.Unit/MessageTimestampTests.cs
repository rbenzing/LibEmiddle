using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.Protocol;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests which message timestamps are accepted. A timestamp is authenticated with the
    /// message, so it cannot be changed after encryption: these tests give the sender a clock
    /// that runs ahead of or behind the receiver's.
    /// </summary>
    [TestClass]
    public class MessageTimestampTests
    {
        private sealed class OffsetClock(TimeSpan offset) : TimeProvider
        {
            public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow + offset;
        }

        private static (DoubleRatchetSession Sender, DoubleRatchetSession Receiver) CreateSessions(DoubleRatchetProtocol protocol)
        {
            var receiverKeyPair = Sodium.GenerateX25519KeyPair();
            byte[] sharedSecret = Sodium.GenerateRandomBytes(32);
            string sessionId = $"session-{Guid.NewGuid():N}";

            return (
                protocol.InitializeSessionAsSender(sharedSecret, receiverKeyPair.PublicKey, sessionId),
                protocol.InitializeSessionAsReceiver(sharedSecret, receiverKeyPair, Sodium.GenerateX25519KeyPair().PublicKey, sessionId));
        }

        [TestMethod]
        [DataRow(4, DisplayName = "4 minutes ahead: within the 5 minute clock skew allowance")]
        [DataRow(-10, DisplayName = "10 minutes old")]
        [DataRow(-6 * 24 * 60, DisplayName = "6 days old: a message may wait in a mailbox")]
        public void Message_TimestampedWithinTheAllowance_IsAccepted(int senderClockOffsetMinutes)
        {
            var receiver = new DoubleRatchetProtocol();
            var sender = new DoubleRatchetProtocol(timeProvider: new OffsetClock(TimeSpan.FromMinutes(senderClockOffsetMinutes)));
            var (senderSession, receiverSession) = CreateSessions(receiver);

            var (_, message) = sender.Encrypt(senderSession, "hello");

            Assert.AreEqual("hello", receiver.Decrypt(receiverSession, message).Item2);
        }

        [TestMethod]
        [DataRow(6, DisplayName = "6 minutes ahead: just past the allowance")]
        [DataRow(30, DisplayName = "30 minutes ahead: accepted before the allowance was enforced")]
        [DataRow(120, DisplayName = "2 hours ahead")]
        public void Message_TimestampedFurtherAheadThanTheClockSkewAllowance_IsRejected(int senderClockOffsetMinutes)
        {
            var receiver = new DoubleRatchetProtocol();
            var sender = new DoubleRatchetProtocol(timeProvider: new OffsetClock(TimeSpan.FromMinutes(senderClockOffsetMinutes)));
            var (senderSession, receiverSession) = CreateSessions(receiver);

            var (_, message) = sender.Encrypt(senderSession, "hello");

            var ex = Assert.ThrowsException<LibEmiddleException>(() => receiver.Decrypt(receiverSession, message));
            Assert.AreEqual(LibEmiddleErrorCode.InvalidMessage, ex.ErrorCode);
            StringAssert.Contains(ex.Message, "5 minutes in the future");
        }

        [TestMethod]
        public void ClockSkewAllowance_IsTheSame_ForTheProtocolAndForMessageValidation()
        {
            var sender = new DoubleRatchetProtocol(timeProvider: new OffsetClock(TimeSpan.FromMinutes(6)));
            var (senderSession, _) = CreateSessions(sender);

            var (_, message) = sender.Encrypt(senderSession, "hello");

            Assert.IsFalse(message.IsValid(), "EncryptedMessage.IsValid() and Decrypt() must agree on what is too far ahead.");
        }
    }
}
