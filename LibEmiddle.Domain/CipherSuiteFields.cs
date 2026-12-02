using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Domain
{
    /// <summary>
    /// The single definition of which post-quantum fields each <see cref="CipherSuite"/>
    /// requires, shared by every type that carries those fields.
    /// </summary>
    internal static class CipherSuiteFields
    {
        /// <summary>
        /// Checks that a key bundle's post-quantum fields are exactly those its suite requires:
        /// all present and correctly sized for the hybrid suite, all absent for the classical
        /// suite. A classical bundle carrying post-quantum fields is rejected so that such
        /// fields can never be mistaken for protection that is not in effect.
        /// </summary>
        internal static bool AreValidForBundle(
            CipherSuite suite,
            byte[]? postQuantumIdentityKey,
            byte[]? postQuantumPreKey,
            uint postQuantumPreKeyId,
            byte[]? postQuantumSignature)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return postQuantumIdentityKey == null
                        && postQuantumPreKey == null
                        && postQuantumPreKeyId == 0
                        && postQuantumSignature == null;

                case CipherSuite.HybridMlKem1024MlDsa87:
                    return postQuantumIdentityKey?.Length == Constants.ML_DSA_87_PUBLIC_KEY_SIZE
                        && postQuantumPreKey?.Length == Constants.ML_KEM_1024_PUBLIC_KEY_SIZE
                        && postQuantumPreKeyId != 0
                        && postQuantumSignature?.Length == Constants.ML_DSA_87_SIGNATURE_SIZE;

                default:
                    return false; // Unknown suite: never guess
            }
        }

        /// <summary>
        /// Checks that an initial handshake message's post-quantum fields are exactly those
        /// its suite requires.
        /// </summary>
        internal static bool AreValidForInitialMessage(
            CipherSuite suite,
            uint? recipientPostQuantumPreKeyId,
            byte[]? postQuantumCiphertext)
        {
            switch (suite)
            {
                case CipherSuite.Classical:
                    return recipientPostQuantumPreKeyId == null && postQuantumCiphertext == null;

                case CipherSuite.HybridMlKem1024MlDsa87:
                    return recipientPostQuantumPreKeyId is > 0
                        && postQuantumCiphertext?.Length == Constants.ML_KEM_1024_CIPHERTEXT_SIZE;

                default:
                    return false; // Unknown suite: never guess
            }
        }
    }
}
