using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;

namespace LibEmiddle.Crypto.PostQuantum
{
    /// <summary>
    /// The only place in the library that calls ML-KEM (FIPS 203) and ML-DSA (FIPS 204).
    /// </summary>
    /// <remarks>
    /// <para>
    /// libsodium does not provide them (1.0.22 has ML-KEM-768, but not ML-KEM-1024 and no
    /// ML-DSA), so these two go through the operating system's
    /// cryptographic library (Windows CNG, or OpenSSL 3.5 or later) via .NET's
    /// <see cref="MLKem"/> and <see cref="MLDsa"/>. That is also the route to a FIPS 140
    /// validated module. Every other asymmetric operation still goes through libsodium.
    /// </para>
    /// <para>
    /// Private keys are handled in FIPS seed form (64 bytes for ML-KEM, 32 bytes for ML-DSA).
    /// Every byte array returned is owned by the caller, who must clear secrets after use.
    /// </para>
    /// </remarks>
    internal static class PostQuantumPrimitives
    {
        /// <summary>
        /// Whether this platform provides both ML-KEM and ML-DSA.
        /// </summary>
        public static bool IsSupported => MLKem.IsSupported && MLDsa.IsSupported;

        /// <summary>
        /// Describes why post-quantum operations are unavailable on this platform.
        /// </summary>
        public const string UnsupportedPlatformMessage =
            "ML-KEM and ML-DSA are not available from this platform's cryptographic library. " +
            "They require an operating system cryptographic library with post-quantum support: a recent Windows 11 or Windows Server 2025 build, or OpenSSL 3.5 or later.";

        /// <summary>
        /// Throws if this platform cannot perform post-quantum operations.
        /// </summary>
        /// <exception cref="LibEmiddleException">With <see cref="LibEmiddleErrorCode.UnsupportedConfiguration"/>.</exception>
        public static void EnsureSupported()
        {
            if (!IsSupported)
                throw new LibEmiddleException(UnsupportedPlatformMessage, LibEmiddleErrorCode.UnsupportedConfiguration);
        }

        /// <summary>
        /// Whether <paramref name="algorithm"/> is a key encapsulation mechanism this class implements.
        /// </summary>
        public static bool IsKem(PostQuantumAlgorithm algorithm) => TryGetKem(algorithm) != null;

        /// <summary>
        /// Whether <paramref name="algorithm"/> is a signature algorithm this class implements.
        /// </summary>
        public static bool IsSignature(PostQuantumAlgorithm algorithm) => TryGetSignature(algorithm) != null;

        /// <summary>
        /// Returns the key, ciphertext and signature sizes of an implemented algorithm, taken
        /// from the platform's own algorithm definitions. Private key size is the seed size.
        /// </summary>
        /// <exception cref="LibEmiddleException">If the algorithm is not implemented.</exception>
        public static PostQuantumKeySizes GetKeySizes(PostQuantumAlgorithm algorithm)
        {
            if (TryGetKem(algorithm) is { } kem)
            {
                return new PostQuantumKeySizes
                {
                    PublicKeyBytes = kem.EncapsulationKeySizeInBytes,
                    PrivateKeyBytes = kem.PrivateSeedSizeInBytes,
                    CiphertextBytes = kem.CiphertextSizeInBytes,
                    SharedSecretBytes = kem.SharedSecretSizeInBytes
                };
            }

            if (TryGetSignature(algorithm) is { } signature)
            {
                return new PostQuantumKeySizes
                {
                    PublicKeyBytes = signature.PublicKeySizeInBytes,
                    PrivateKeyBytes = signature.PrivateSeedSizeInBytes,
                    SignatureBytes = signature.SignatureSizeInBytes
                };
            }

            throw NotImplemented(algorithm);
        }

        #region ML-KEM

        /// <summary>
        /// Generates an ML-KEM key pair.
        /// </summary>
        /// <returns>The encapsulation key as <c>PublicKey</c> and the 64-byte seed as <c>PrivateKey</c>.</returns>
        public static KeyPair GenerateKemKeyPair(PostQuantumAlgorithm algorithm)
        {
            MLKemAlgorithm kem = GetKem(algorithm);
            EnsureSupported();

            using MLKem key = MLKem.GenerateKey(kem);
            return new KeyPair(key.ExportEncapsulationKey(), key.ExportPrivateSeed());
        }

        /// <summary>
        /// Checks that <paramref name="encapsulationKey"/> is a well-formed ML-KEM public key
        /// (correct length and FIPS 203 modulus check). Returns false rather than throwing.
        /// </summary>
        public static bool ValidateKemPublicKey(PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> encapsulationKey)
        {
            if (TryGetKem(algorithm) is not { } kem || !IsSupported)
                return false;

            if (encapsulationKey.Length != kem.EncapsulationKeySizeInBytes)
                return false;

            try
            {
                using MLKem key = MLKem.ImportEncapsulationKey(kem, encapsulationKey);

                // Some platforms defer the FIPS 203 modulus check until first use.
                Span<byte> ciphertext = stackalloc byte[kem.CiphertextSizeInBytes];
                Span<byte> sharedSecret = stackalloc byte[kem.SharedSecretSizeInBytes];
                key.Encapsulate(ciphertext, sharedSecret);
                CryptographicOperations.ZeroMemory(sharedSecret);
                return true;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        /// <summary>
        /// Encapsulates a fresh shared secret to an ML-KEM public key.
        /// </summary>
        /// <exception cref="LibEmiddleException">With <see cref="LibEmiddleErrorCode.InvalidKey"/> if the key is malformed.</exception>
        public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(
            PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> encapsulationKey)
        {
            MLKemAlgorithm kem = GetKem(algorithm);
            EnsureSupported();

            if (encapsulationKey.Length != kem.EncapsulationKeySizeInBytes)
            {
                throw new LibEmiddleException(
                    $"{kem.Name} public key must be {kem.EncapsulationKeySizeInBytes} bytes.",
                    LibEmiddleErrorCode.InvalidKey);
            }

            byte[] ciphertext = new byte[kem.CiphertextSizeInBytes];
            byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];

            try
            {
                using MLKem key = MLKem.ImportEncapsulationKey(kem, encapsulationKey);
                key.Encapsulate(ciphertext, sharedSecret);
                return (ciphertext, sharedSecret);
            }
            catch (CryptographicException ex)
            {
                SecureMemory.SecureClear(sharedSecret);
                throw new LibEmiddleException(
                    $"{kem.Name} public key was rejected.", LibEmiddleErrorCode.InvalidKey, ex);
            }
        }

        /// <summary>
        /// Recovers the shared secret from an ML-KEM ciphertext.
        /// </summary>
        /// <remarks>
        /// ML-KEM rejects implicitly: a ciphertext of the right length that was tampered with
        /// does not fail here, it yields an unrelated secret. Callers must therefore confirm
        /// the secret through the keys derived from it, never by this call succeeding.
        /// </remarks>
        /// <exception cref="LibEmiddleException">If the seed or ciphertext has the wrong length or the seed is rejected.</exception>
        public static byte[] Decapsulate(
            PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> privateSeed, ReadOnlySpan<byte> ciphertext)
        {
            MLKemAlgorithm kem = GetKem(algorithm);
            EnsureSupported();

            if (privateSeed.Length != kem.PrivateSeedSizeInBytes)
            {
                throw new LibEmiddleException(
                    $"{kem.Name} private seed must be {kem.PrivateSeedSizeInBytes} bytes.",
                    LibEmiddleErrorCode.InvalidKey);
            }

            if (ciphertext.Length != kem.CiphertextSizeInBytes)
            {
                throw new LibEmiddleException(
                    $"{kem.Name} ciphertext must be {kem.CiphertextSizeInBytes} bytes.",
                    LibEmiddleErrorCode.InvalidMessage);
            }

            byte[] sharedSecret = new byte[kem.SharedSecretSizeInBytes];

            try
            {
                using MLKem key = MLKem.ImportPrivateSeed(kem, privateSeed);
                key.Decapsulate(ciphertext, sharedSecret);
                return sharedSecret;
            }
            catch (CryptographicException ex)
            {
                SecureMemory.SecureClear(sharedSecret);
                throw new LibEmiddleException(
                    $"{kem.Name} decapsulation failed.", LibEmiddleErrorCode.DecryptionFailed, ex);
            }
        }

        #endregion

        #region ML-DSA

        /// <summary>
        /// Generates an ML-DSA key pair.
        /// </summary>
        /// <returns>The public key as <c>PublicKey</c> and the 32-byte seed as <c>PrivateKey</c>.</returns>
        public static KeyPair GenerateSignatureKeyPair(PostQuantumAlgorithm algorithm)
        {
            MLDsaAlgorithm signature = GetSignature(algorithm);
            EnsureSupported();

            using MLDsa key = MLDsa.GenerateKey(signature);
            return new KeyPair(key.ExportMLDsaPublicKey(), key.ExportMLDsaPrivateSeed());
        }

        /// <summary>
        /// Derives the ML-DSA public key that belongs to a private seed.
        /// </summary>
        /// <exception cref="LibEmiddleException">With <see cref="LibEmiddleErrorCode.InvalidKey"/> if the seed is malformed.</exception>
        public static byte[] DeriveSignaturePublicKey(PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> privateSeed)
        {
            using MLDsa key = ImportSignatureSeed(algorithm, privateSeed);
            return key.ExportMLDsaPublicKey();
        }

        /// <summary>
        /// Signs <paramref name="message"/> with ML-DSA.
        /// </summary>
        /// <exception cref="LibEmiddleException">With <see cref="LibEmiddleErrorCode.InvalidKey"/> if the seed is malformed.</exception>
        public static byte[] Sign(PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> privateSeed, ReadOnlySpan<byte> message)
        {
            using MLDsa key = ImportSignatureSeed(algorithm, privateSeed);

            byte[] signature = new byte[key.Algorithm.SignatureSizeInBytes];
            key.SignData(message, signature);
            return signature;
        }

        /// <summary>
        /// Verifies an ML-DSA signature. Returns false for a wrong-length or malformed public
        /// key or signature as well as for a signature that does not verify; it never throws
        /// for bad input, and returns false when the platform lacks ML-DSA.
        /// </summary>
        public static bool Verify(
            PostQuantumAlgorithm algorithm,
            ReadOnlySpan<byte> publicKey,
            ReadOnlySpan<byte> message,
            ReadOnlySpan<byte> signature)
        {
            if (TryGetSignature(algorithm) is not { } parameters || !IsSupported)
                return false;

            if (publicKey.Length != parameters.PublicKeySizeInBytes ||
                signature.Length != parameters.SignatureSizeInBytes)
            {
                return false;
            }

            try
            {
                using MLDsa key = MLDsa.ImportMLDsaPublicKey(parameters, publicKey);
                return key.VerifyData(message, signature);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private static MLDsa ImportSignatureSeed(PostQuantumAlgorithm algorithm, ReadOnlySpan<byte> privateSeed)
        {
            MLDsaAlgorithm signature = GetSignature(algorithm);
            EnsureSupported();

            if (privateSeed.Length != signature.PrivateSeedSizeInBytes)
            {
                throw new LibEmiddleException(
                    $"{signature.Name} private seed must be {signature.PrivateSeedSizeInBytes} bytes.",
                    LibEmiddleErrorCode.InvalidKey);
            }

            try
            {
                return MLDsa.ImportMLDsaPrivateSeed(signature, privateSeed);
            }
            catch (CryptographicException ex)
            {
                throw new LibEmiddleException(
                    $"{signature.Name} private seed was rejected.", LibEmiddleErrorCode.InvalidKey, ex);
            }
        }

        #endregion

        private static MLKemAlgorithm? TryGetKem(PostQuantumAlgorithm algorithm) => algorithm switch
        {
            PostQuantumAlgorithm.MlKem512 => MLKemAlgorithm.MLKem512,
            PostQuantumAlgorithm.MlKem768 => MLKemAlgorithm.MLKem768,
            PostQuantumAlgorithm.MlKem1024 => MLKemAlgorithm.MLKem1024,
            _ => null
        };

        private static MLDsaAlgorithm? TryGetSignature(PostQuantumAlgorithm algorithm) => algorithm switch
        {
            PostQuantumAlgorithm.MlDsa44 => MLDsaAlgorithm.MLDsa44,
            PostQuantumAlgorithm.MlDsa65 => MLDsaAlgorithm.MLDsa65,
            PostQuantumAlgorithm.MlDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => null
        };

        private static MLKemAlgorithm GetKem(PostQuantumAlgorithm algorithm) =>
            TryGetKem(algorithm) ?? throw NotImplemented(algorithm);

        private static MLDsaAlgorithm GetSignature(PostQuantumAlgorithm algorithm) =>
            TryGetSignature(algorithm) ?? throw NotImplemented(algorithm);

        private static LibEmiddleException NotImplemented(PostQuantumAlgorithm algorithm) =>
            new($"Post-quantum algorithm {algorithm} is not implemented for this operation.",
                LibEmiddleErrorCode.UnsupportedConfiguration);
    }
}
