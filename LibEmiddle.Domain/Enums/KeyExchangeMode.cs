namespace LibEmiddle.Domain.Enums
{
    /// <summary>
    /// Defines the cryptographic key exchange mode to use for session establishment.
    /// Each mode maps to exactly one <see cref="CipherSuite"/>; modes are never negotiated.
    /// </summary>
    public enum KeyExchangeMode
    {
        /// <summary>
        /// Classical X25519 key exchange with Ed25519 signatures
        /// (<see cref="CipherSuite.Classical"/>). The default, and wire-compatible with
        /// protocol 2.0 peers. Not resistant to quantum attack.
        /// </summary>
        Classical = 0,

        /// <summary>
        /// Hybrid key exchange (<see cref="CipherSuite.HybridMlKem1024MlDsa87"/>): X25519
        /// combined with ML-KEM-1024, prekeys signed with Ed25519 and ML-DSA-87, HKDF-SHA-512.
        /// A client in this mode only talks to peers that are also in this mode. Requires
        /// ML-KEM and ML-DSA support in the operating system's cryptographic library.
        /// </summary>
        Hybrid = 1,

        /// <summary>
        /// Post-quantum algorithms only, with no classical component. Not implemented:
        /// selecting it is rejected when the client is constructed.
        /// </summary>
        PostQuantum = 2
    }
}
