using System.Security.Cryptography;
using System.Text;
using LibEmiddle.Core;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// Builds the byte strings the hybrid cipher suite signs and feeds to its key derivation.
    /// </summary>
    /// <remarks>
    /// Both schedules start with their own domain-separation label and encode every field
    /// with <see cref="CanonicalEncoding"/>, so neither can be confused with the other, with
    /// a classical prekey signature (which covers a bare 32-byte key), or with any other
    /// payload the identity key signs. The formats are wire contracts: changing a label, a
    /// field or the field order breaks interoperability with every existing hybrid peer.
    /// </remarks>
    internal static class HybridHandshakeTranscript
    {
        private static ReadOnlySpan<byte> BundleDomain => "LibEmiddle-Hybrid-Bundle-v1"u8;
        private static ReadOnlySpan<byte> SessionDomain => "LibEmiddle-Hybrid-Session-v1"u8;

        /// <summary>
        /// The data a hybrid key bundle's two signatures cover: the suite, the protocol
        /// version, both identity keys, both prekeys with their identifiers, and the creation
        /// time. Signing the suite and version is what makes them tamper-evident.
        /// </summary>
        internal static byte[] ForBundle(
            CipherSuite suite,
            string protocolVersion,
            ReadOnlySpan<byte> identityKey,
            ReadOnlySpan<byte> postQuantumIdentityKey,
            uint signedPreKeyId,
            ReadOnlySpan<byte> signedPreKey,
            uint postQuantumPreKeyId,
            ReadOnlySpan<byte> postQuantumPreKey,
            long creationTimestamp)
        {
            using var ms = new MemoryStream();

            CanonicalEncoding.WriteField(ms, BundleDomain);
            ms.WriteByte((byte)suite);
            CanonicalEncoding.WriteField(ms, Encoding.UTF8.GetBytes(protocolVersion ?? string.Empty));
            CanonicalEncoding.WriteField(ms, identityKey);
            CanonicalEncoding.WriteField(ms, postQuantumIdentityKey);
            CanonicalEncoding.WriteUInt32(ms, signedPreKeyId);
            CanonicalEncoding.WriteField(ms, signedPreKey);
            CanonicalEncoding.WriteUInt32(ms, postQuantumPreKeyId);
            CanonicalEncoding.WriteField(ms, postQuantumPreKey);
            CanonicalEncoding.WriteInt64(ms, creationTimestamp);

            return ms.ToArray();
        }

        /// <summary>
        /// The HKDF <c>info</c> for the hybrid session key: the label, the suite, and a
        /// SHA-512 hash of every public value exchanged in the handshake.
        /// </summary>
        /// <remarks>
        /// Binding the whole handshake into the key means both sides derive the same key only
        /// if they saw the same suite, identities, prekeys, ephemeral key and ML-KEM
        /// ciphertext. Any substitution or relabelling in transit yields different keys, so
        /// the first message fails to decrypt instead of establishing a session.
        /// </remarks>
        internal static byte[] ForSessionKey(
            CipherSuite suite,
            ReadOnlySpan<byte> senderIdentityKey,
            ReadOnlySpan<byte> recipientIdentityKey,
            ReadOnlySpan<byte> recipientPostQuantumIdentityKey,
            uint signedPreKeyId,
            ReadOnlySpan<byte> signedPreKey,
            uint? oneTimePreKeyId,
            ReadOnlySpan<byte> oneTimePreKey,
            uint postQuantumPreKeyId,
            ReadOnlySpan<byte> postQuantumPreKey,
            ReadOnlySpan<byte> senderEphemeralKey,
            ReadOnlySpan<byte> postQuantumCiphertext)
        {
            using var transcript = new MemoryStream();

            CanonicalEncoding.WriteField(transcript, senderIdentityKey);
            CanonicalEncoding.WriteField(transcript, recipientIdentityKey);
            CanonicalEncoding.WriteField(transcript, recipientPostQuantumIdentityKey);
            CanonicalEncoding.WriteUInt32(transcript, signedPreKeyId);
            CanonicalEncoding.WriteField(transcript, signedPreKey);
            // Prekey identifiers are never zero, so zero unambiguously means "no one-time prekey".
            CanonicalEncoding.WriteUInt32(transcript, oneTimePreKeyId ?? 0);
            CanonicalEncoding.WriteField(transcript, oneTimePreKey);
            CanonicalEncoding.WriteUInt32(transcript, postQuantumPreKeyId);
            CanonicalEncoding.WriteField(transcript, postQuantumPreKey);
            CanonicalEncoding.WriteField(transcript, senderEphemeralKey);
            CanonicalEncoding.WriteField(transcript, postQuantumCiphertext);

            using var info = new MemoryStream();

            CanonicalEncoding.WriteField(info, SessionDomain);
            info.WriteByte((byte)suite);
            info.Write(SHA512.HashData(transcript.GetBuffer().AsSpan(0, (int)transcript.Length)));

            return info.ToArray();
        }
    }
}
