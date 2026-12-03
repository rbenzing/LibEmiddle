using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// The handshake policy of one endpoint: which cipher suite it uses and the oldest
    /// protocol version it accepts from peers.
    /// </summary>
    /// <remarks>
    /// An endpoint uses exactly one suite. It publishes bundles for that suite, starts
    /// sessions only with bundles of that suite, and accepts handshakes only of that suite.
    /// Nothing is negotiated, so a peer or a network attacker cannot talk it down to a
    /// weaker suite.
    /// </remarks>
    public sealed class X3DHOptions
    {
        /// <summary>
        /// The cipher suite this endpoint uses and requires of its peers.
        /// </summary>
        public CipherSuite CipherSuite { get; init; } = CipherSuite.Classical;

        /// <summary>
        /// The oldest peer protocol version accepted, as <c>"major.minor"</c>.
        /// </summary>
        /// <remarks>
        /// In the hybrid suite the peer's version is covered by the bundle signatures. In the
        /// classical suite it is not signed, so there it guards against misconfiguration and
        /// reports an out-of-date peer clearly, but does not stop an attacker relabelling a bundle.
        /// </remarks>
        public string MinimumProtocolVersion { get; init; } =
            $"{ProtocolVersion.MIN_SUPPORTED_MAJOR_VERSION}.0";

        /// <summary>
        /// This endpoint's long-term ML-DSA-87 identity key pair: the 2592-byte public key
        /// and the 32-byte private seed. Required for
        /// <see cref="CipherSuite.HybridMlKem1024MlDsa87"/>, unused otherwise.
        /// </summary>
        public KeyPair? PostQuantumIdentityKeyPair { get; init; }
    }
}
