using System.Security.Cryptography;
using System.Text;
using LibEmiddle.Core;
using LibEmiddle.Domain;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// Derives the identifier of a 1:1 session from the handshake that created it.
    /// </summary>
    /// <remarks>
    /// Both parties must use the same session identifier: every message carries it, and a
    /// message for another session is rejected. Neither party can pick it for the other, so it
    /// is computed from values both hold after the handshake. The sender's ephemeral key is
    /// fresh for every handshake, which makes the identifier unique to it; the two identity
    /// keys tie it to the parties. The result contains only hexadecimal digits, so it is safe
    /// to use in a file name.
    /// </remarks>
    internal static class HandshakeSessionId
    {
        private const string Label = "LibEmiddle-SessionId-v1";
        private const int IdBytes = 16;

        /// <param name="initialMessage">The initiator's handshake message.</param>
        /// <param name="recipientIdentityKey">The Ed25519 identity public key of the party the handshake was made with.</param>
        public static string Derive(InitialMessageData initialMessage, ReadOnlySpan<byte> recipientIdentityKey)
        {
            ArgumentNullException.ThrowIfNull(initialMessage);

            using var input = new MemoryStream();
            CanonicalEncoding.WriteField(input, Encoding.UTF8.GetBytes(Label));
            CanonicalEncoding.WriteField(input, initialMessage.SenderIdentityKeyPublic);
            CanonicalEncoding.WriteField(input, recipientIdentityKey);
            CanonicalEncoding.WriteField(input, initialMessage.SenderEphemeralKeyPublic);

            byte[] hash = SHA256.HashData(input.ToArray());
            return "chat-" + Convert.ToHexString(hash, 0, IdBytes).ToLowerInvariant();
        }
    }
}
