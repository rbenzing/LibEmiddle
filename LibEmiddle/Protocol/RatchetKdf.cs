using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// The Double Ratchet key derivation functions, selected by cipher suite.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see cref="CipherSuite.Classical"/> uses the HKDF-SHA-256 schedule it has always
    /// used. <see cref="CipherSuite.HybridMlKem1024MlDsa87"/> uses HKDF-SHA-512
    /// (RFC 5869, full extract-then-expand at every step) with its own labels.
    /// </para>
    /// <para>
    /// Because the suites use different hash functions and labels, the same input keys
    /// produce unrelated outputs under each suite. A session can therefore never be
    /// continued, or a message decrypted, under a suite other than the one it was
    /// established with.
    /// </para>
    /// </remarks>
    internal static class RatchetKdf
    {
        private static ReadOnlySpan<byte> HybridRootKeyInfo => "LibEmiddle-Hybrid-RootKey-v1"u8;
        private static ReadOnlySpan<byte> HybridChainKeyInfo => "LibEmiddle-Hybrid-ChainKey-v1"u8;
        private static ReadOnlySpan<byte> HybridMessageKeyInfo => "LibEmiddle-Hybrid-MessageKey-v1"u8;
        private static ReadOnlySpan<byte> HybridChainAdvanceInfo => "LibEmiddle-Hybrid-ChainAdvance-v1"u8;

        /// <summary>
        /// Derives the initial root key and chain key from the handshake's shared secret.
        /// </summary>
        internal static (byte[] RootKey, byte[] ChainKey) DeriveInitialSessionKeys(
            CipherSuite suite, ReadOnlySpan<byte> sharedSecret)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return Sodium.DeriveInitialSessionKeys(sharedSecret);

                case CipherSuite.HybridMlKem1024MlDsa87:
                    RequireKeySize(sharedSecret, nameof(sharedSecret));
                    return ExtractRootAndChain(salt: default, sharedSecret);

                default:
                    throw Unknown(suite);
            }
        }

        /// <summary>
        /// Derives the next root key and a new chain key from the current root key and a
        /// Diffie-Hellman output (one DH ratchet step).
        /// </summary>
        internal static (byte[] RootKey, byte[] ChainKey) DeriveRatchetKeys(
            CipherSuite suite, ReadOnlySpan<byte> currentRootKey, ReadOnlySpan<byte> dhOutput)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return Sodium.DeriveRatchetKeys(currentRootKey, dhOutput);

                case CipherSuite.HybridMlKem1024MlDsa87:
                    RequireKeySize(currentRootKey, nameof(currentRootKey));
                    RequireKeySize(dhOutput, nameof(dhOutput));
                    return ExtractRootAndChain(salt: currentRootKey, dhOutput);

                default:
                    throw Unknown(suite);
            }
        }

        /// <summary>
        /// Derives the message key for the current position in a chain.
        /// </summary>
        internal static byte[] DeriveMessageKey(CipherSuite suite, ReadOnlySpan<byte> chainKey)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return Sodium.DeriveMessageKey(chainKey);

                case CipherSuite.HybridMlKem1024MlDsa87:
                    RequireKeySize(chainKey, nameof(chainKey));
                    return Sodium.HkdfSha512Derive(chainKey, salt: default, HybridMessageKeyInfo, Constants.MESSAGE_KEY_SIZE);

                default:
                    throw Unknown(suite);
            }
        }

        /// <summary>
        /// Derives the next chain key from the current one (one symmetric ratchet step).
        /// </summary>
        internal static byte[] AdvanceChainKey(CipherSuite suite, ReadOnlySpan<byte> chainKey)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return Sodium.AdvanceChainKey(chainKey);

                case CipherSuite.HybridMlKem1024MlDsa87:
                    RequireKeySize(chainKey, nameof(chainKey));
                    return Sodium.HkdfSha512Derive(chainKey, salt: default, HybridChainAdvanceInfo, Constants.CHAIN_KEY_SIZE);

                default:
                    throw Unknown(suite);
            }
        }

        private static (byte[] RootKey, byte[] ChainKey) ExtractRootAndChain(
            ReadOnlySpan<byte> salt, ReadOnlySpan<byte> inputKeyMaterial)
        {
            byte[] prk = Sodium.HkdfSha512Extract(salt, inputKeyMaterial);
            byte[]? rootKey = null;

            try
            {
                rootKey = Sodium.HkdfSha512Expand(prk, HybridRootKeyInfo, Constants.ROOT_KEY_SIZE);
                byte[] chainKey = Sodium.HkdfSha512Expand(prk, HybridChainKeyInfo, Constants.CHAIN_KEY_SIZE);

                byte[] result = rootKey;
                rootKey = null; // Ownership passes to the caller; do not clear it below.
                return (result, chainKey);
            }
            finally
            {
                SecureMemory.SecureClear(prk);
                SecureMemory.SecureClear(rootKey);
            }
        }

        private static void RequireKeySize(ReadOnlySpan<byte> key, string name)
        {
            if (key.Length != Constants.ROOT_KEY_SIZE)
                throw new ArgumentException($"Key must be {Constants.ROOT_KEY_SIZE} bytes.", name);
        }

        private static LibEmiddleException Unknown(CipherSuite suite) =>
            new($"Cipher suite {suite} is not implemented.", LibEmiddleErrorCode.UnsupportedConfiguration);
    }
}
