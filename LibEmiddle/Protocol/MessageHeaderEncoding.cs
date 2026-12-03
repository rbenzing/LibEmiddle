using System.Text;
using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// Builds the associated data that binds a Double Ratchet message's header to its ciphertext.
    /// </summary>
    /// <remarks>
    /// The header is sent in the clear and the receiver acts on it before it can verify anything:
    /// it selects the ratchet key, the position in the chain and the number of keys to skip.
    /// Passing the header to AES-GCM as associated data makes a message fail authentication if
    /// any of it was changed, as the Double Ratchet specification requires
    /// (<c>ENCRYPT(mk, plaintext, CONCAT(AD, header))</c>).
    ///
    /// Every field the sender sets is covered. The session identifier takes the place of the
    /// specification's <c>AD</c>: for a session created by a handshake it is derived from both
    /// identity keys (see <see cref="HandshakeSessionId"/>), so it also ties the message to the
    /// two parties.
    ///
    /// Fields that are set after encryption, by the layers that route a message
    /// (<see cref="EncryptedMessage.SenderIdentityKey"/>, <see cref="EncryptedMessage.Headers"/>),
    /// are not covered.
    /// </remarks>
    internal static class MessageHeaderEncoding
    {
        private const string Label = "LibEmiddle-MessageHeader-v1";

        /// <summary>
        /// Encodes the header of <paramref name="message"/> for use as AEAD associated data.
        /// </summary>
        /// <param name="suite">The cipher suite of the session the message belongs to.</param>
        /// <param name="message">The message. Its ciphertext and nonce are not read.</param>
        public static byte[] AssociatedData(CipherSuite suite, EncryptedMessage message)
        {
            ArgumentNullException.ThrowIfNull(message);
            ArgumentNullException.ThrowIfNull(message.SenderDHKey);

            using var data = new MemoryStream();
            CanonicalEncoding.WriteField(data, Encoding.UTF8.GetBytes(Label));
            data.WriteByte((byte)suite);
            CanonicalEncoding.WriteField(data, Encoding.UTF8.GetBytes(message.SessionId));
            CanonicalEncoding.WriteField(data, message.SenderDHKey);
            CanonicalEncoding.WriteUInt32(data, message.SenderMessageNumber);
            CanonicalEncoding.WriteUInt32(data, message.PreviousChainLength);
            CanonicalEncoding.WriteInt64(data, message.Timestamp);
            CanonicalEncoding.WriteField(data, Encoding.UTF8.GetBytes(message.MessageId ?? string.Empty));
            return data.ToArray();
        }
    }
}
