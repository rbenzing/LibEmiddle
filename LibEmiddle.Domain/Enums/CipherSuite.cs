namespace LibEmiddle.Domain.Enums
{
    /// <summary>
    /// Identifies the complete set of algorithms a key bundle, handshake and session use.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A suite is fixed for the lifetime of a session and is never negotiated: an endpoint
    /// publishes bundles for exactly one suite and accepts handshakes for exactly that suite.
    /// With nothing to negotiate there is nothing for an attacker to downgrade.
    /// </para>
    /// <para>
    /// The numeric values are part of the wire format and of the signed handshake transcript.
    /// Never renumber or reuse them. <see cref="Classical"/> is zero so that bundles, messages
    /// and persisted sessions written before this field existed deserialize as classical.
    /// </para>
    /// </remarks>
    public enum CipherSuite : byte
    {
        /// <summary>
        /// X25519 key agreement, Ed25519 signatures, AES-256-GCM, HKDF-SHA-256.
        /// Wire-compatible with protocol 2.0 peers. Offers no protection against an adversary
        /// with a cryptographically relevant quantum computer.
        /// </summary>
        Classical = 0,

        /// <summary>
        /// X25519 combined with ML-KEM-1024 (FIPS 203) for key agreement, prekeys signed with
        /// both Ed25519 and ML-DSA-87 (FIPS 204), AES-256-GCM, HKDF-SHA-512.
        /// The session key stays secret unless both X25519 and ML-KEM-1024 are broken.
        /// </summary>
        HybridMlKem1024MlDsa87 = 1
    }
}
