using System.Diagnostics;
using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;

namespace LibEmiddle.Crypto.PostQuantum
{
    /// <summary>
    /// <see cref="IPostQuantumCrypto"/> for one ML-KEM (FIPS 203) or ML-DSA (FIPS 204)
    /// parameter set, backed by the operating system's cryptographic library through
    /// <see cref="PostQuantumPrimitives"/>.
    /// </summary>
    /// <remarks>
    /// Private keys are carried in FIPS seed form. The operations are CPU-bound and complete
    /// synchronously; the task-returning signatures come from the interface.
    /// </remarks>
    internal sealed class PlatformPostQuantumCrypto : IPostQuantumCrypto
    {
        private readonly PostQuantumAlgorithm _algorithm;
        private readonly PostQuantumOptions _options;
        private readonly bool _isKem;

        /// <exception cref="Domain.Exceptions.LibEmiddleException">
        /// If the algorithm is not implemented or the platform lacks ML-KEM/ML-DSA.
        /// </exception>
        public PlatformPostQuantumCrypto(PostQuantumAlgorithm algorithm, PostQuantumOptions? options = null)
        {
            // Throws for an algorithm that is not implemented, so an instance always works.
            _ = PostQuantumPrimitives.GetKeySizes(algorithm);
            PostQuantumPrimitives.EnsureSupported();

            _algorithm = algorithm;
            _options = options ?? PostQuantumOptions.Default();
            _isKem = PostQuantumPrimitives.IsKem(algorithm);
        }

        public PostQuantumAlgorithm Algorithm => _algorithm;

        /// <summary>
        /// Always true: only FIPS 203 and FIPS 204 parameter sets can be constructed.
        /// </summary>
        public bool IsNistApproved => true;

        public int SecurityLevel => PostQuantumCryptoFactory.GetSecurityLevel(_algorithm);

        public PostQuantumPerformance PerformanceProfile => _options.PerformanceProfile;

        public Task<PostQuantumKeyPair> GenerateKeyPairAsync()
        {
            KeyPair generated = _isKem
                ? PostQuantumPrimitives.GenerateKemKeyPair(_algorithm)
                : PostQuantumPrimitives.GenerateSignatureKeyPair(_algorithm);

            try
            {
                DateTime now = DateTime.UtcNow;
                string keyId = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));

                var privateKey = new PostQuantumPrivateKey { Algorithm = _algorithm, KeyId = keyId, CreatedAt = now };
                privateKey.SetKeyData(generated.PrivateKey); // Stores its own copy

                return Task.FromResult(new PostQuantumKeyPair
                {
                    Algorithm = _algorithm,
                    PublicKey = new PostQuantumPublicKey
                    {
                        Algorithm = _algorithm,
                        KeyData = generated.PublicKey,
                        KeyId = keyId,
                        CreatedAt = now
                    },
                    PrivateKey = privateKey,
                    CreatedAt = now,
                    ExpiresAt = _options.KeyExpiration.HasValue ? now.Add(_options.KeyExpiration.Value) : null
                });
            }
            finally
            {
                SecureMemory.SecureClear(generated.PrivateKey);
            }
        }

        public Task<KemResult> EncapsulateAsync(PostQuantumPublicKey publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            RequireKem();
            RequireSameAlgorithm(publicKey.Algorithm);

            var (ciphertext, sharedSecret) = PostQuantumPrimitives.Encapsulate(_algorithm, publicKey.KeyData);

            return Task.FromResult(new KemResult
            {
                Ciphertext = ciphertext,
                SharedSecret = sharedSecret,
                Metadata = new Dictionary<string, object> { ["Algorithm"] = _algorithm.ToString() }
            });
        }

        /// <remarks>
        /// Returns null for a ciphertext of the wrong length. A ciphertext of the right length
        /// that was tampered with does not fail: ML-KEM rejects implicitly and returns an
        /// unrelated secret, so the caller must confirm the secret by using it.
        /// </remarks>
        public Task<byte[]?> DecapsulateAsync(PostQuantumPrivateKey privateKey, byte[] ciphertext)
        {
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentNullException.ThrowIfNull(ciphertext);
            RequireKem();
            RequireSameAlgorithm(privateKey.Algorithm);

            if (ciphertext.Length != PostQuantumPrimitives.GetKeySizes(_algorithm).CiphertextBytes)
            {
                LoggingManager.LogWarning(nameof(PlatformPostQuantumCrypto),
                    $"Invalid ciphertext length for algorithm {_algorithm}");
                return Task.FromResult<byte[]?>(null);
            }

            byte[] seed = privateKey.GetKeyDataCopy();
            try
            {
                return Task.FromResult<byte[]?>(PostQuantumPrimitives.Decapsulate(_algorithm, seed, ciphertext));
            }
            finally
            {
                SecureMemory.SecureClear(seed);
            }
        }

        public Task<byte[]> SignAsync(PostQuantumPrivateKey privateKey, byte[] message)
        {
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentNullException.ThrowIfNull(message);
            RequireSignature();
            RequireSameAlgorithm(privateKey.Algorithm);

            byte[] seed = privateKey.GetKeyDataCopy();
            try
            {
                return Task.FromResult(PostQuantumPrimitives.Sign(_algorithm, seed, message));
            }
            finally
            {
                SecureMemory.SecureClear(seed);
            }
        }

        public Task<bool> VerifyAsync(PostQuantumPublicKey publicKey, byte[] message, byte[] signature)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            ArgumentNullException.ThrowIfNull(message);
            ArgumentNullException.ThrowIfNull(signature);
            RequireSignature();
            RequireSameAlgorithm(publicKey.Algorithm);

            return Task.FromResult(PostQuantumPrimitives.Verify(_algorithm, publicKey.KeyData, message, signature));
        }

        /// <summary>
        /// Not supported. A KEM has no symmetric "agreement" between two key pairs: one side
        /// encapsulates and sends a ciphertext, the other decapsulates. Combining ML-KEM with
        /// X25519 also needs the handshake transcript to be bound into the derived key. Use
        /// <see cref="KeyExchangeMode.Hybrid"/>, which does both, or call
        /// <see cref="EncapsulateAsync"/> and <see cref="DecapsulateAsync"/> directly.
        /// </summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public Task<byte[]> HybridKeyAgreementAsync(
            byte[] classicalPrivateKey,
            PostQuantumPrivateKey postQuantumPrivateKey,
            byte[] classicalPublicKey,
            PostQuantumPublicKey postQuantumPublicKey)
        {
            throw new NotSupportedException(
                "A hybrid key agreement cannot be computed from two static key pairs: ML-KEM needs an " +
                "encapsulating side and a decapsulating side. Use KeyExchangeMode.Hybrid for sessions, " +
                "or EncapsulateAsync/DecapsulateAsync directly.");
        }

        /// <summary>
        /// Measures one run of <paramref name="operation"/> on this machine. The figures are a
        /// single sample, not a benchmark.
        /// </summary>
        /// <exception cref="NotSupportedException">If the algorithm does not perform that operation.</exception>
        public async Task<OperationMetrics> EstimatePerformanceAsync(PostQuantumOperation operation)
        {
            PostQuantumKeySizes sizes = PostQuantumPrimitives.GetKeySizes(_algorithm);
            byte[] message = "LibEmiddle performance sample"u8.ToArray();

            using PostQuantumPrivateKeyScope keys = new(await GenerateKeyPairAsync());
            var stopwatch = Stopwatch.StartNew();
            int resultSize;

            switch (operation)
            {
                case PostQuantumOperation.KeyGeneration:
                    using (var extra = new PostQuantumPrivateKeyScope(await GenerateKeyPairAsync()))
                    {
                        resultSize = sizes.PublicKeyBytes + sizes.PrivateKeyBytes;
                    }
                    break;

                case PostQuantumOperation.Encapsulation:
                {
                    KemResult result = await EncapsulateAsync(keys.Pair.PublicKey);
                    SecureMemory.SecureClear(result.SharedSecret);
                    resultSize = sizes.CiphertextBytes;
                    break;
                }

                case PostQuantumOperation.Decapsulation:
                {
                    KemResult encapsulated = await EncapsulateAsync(keys.Pair.PublicKey);
                    SecureMemory.SecureClear(encapsulated.SharedSecret);
                    stopwatch.Restart(); // Time only the decapsulation
                    byte[]? secret = await DecapsulateAsync(keys.Pair.PrivateKey, encapsulated.Ciphertext);
                    SecureMemory.SecureClear(secret);
                    resultSize = sizes.SharedSecretBytes;
                    break;
                }

                case PostQuantumOperation.Sign:
                    await SignAsync(keys.Pair.PrivateKey, message);
                    resultSize = sizes.SignatureBytes;
                    break;

                case PostQuantumOperation.Verify:
                {
                    byte[] signature = await SignAsync(keys.Pair.PrivateKey, message);
                    stopwatch.Restart(); // Time only the verification
                    await VerifyAsync(keys.Pair.PublicKey, message, signature);
                    resultSize = 1;
                    break;
                }

                default:
                    throw new NotSupportedException($"{_algorithm} does not perform {operation}.");
            }

            stopwatch.Stop();
            return new OperationMetrics { EstimatedDuration = stopwatch.Elapsed, ResultSizeBytes = resultSize };
        }

        /// <summary>
        /// Exercises the algorithm end to end: a round trip must succeed and a tampered input
        /// must not be accepted. Reports success only if every check passes.
        /// </summary>
        public async Task<PostQuantumTestResults> RunSelfTestAsync()
        {
            var results = new PostQuantumTestResults { TestTime = DateTime.UtcNow };
            results.Metadata["Algorithm"] = _algorithm.ToString();

            using PostQuantumPrivateKeyScope keys = new(await GenerateKeyPairAsync());
            bool success;

            if (_isKem)
            {
                KemResult encapsulated = await EncapsulateAsync(keys.Pair.PublicKey);
                byte[]? decapsulated = await DecapsulateAsync(keys.Pair.PrivateKey, encapsulated.Ciphertext);
                bool roundTrip = decapsulated != null &&
                    CryptographicOperations.FixedTimeEquals(decapsulated, encapsulated.SharedSecret);

                byte[] tampered = encapsulated.Ciphertext.ToArray();
                tampered[0] ^= 0x01;
                byte[]? fromTampered = await DecapsulateAsync(keys.Pair.PrivateKey, tampered);
                bool tamperDetected = fromTampered != null &&
                    !CryptographicOperations.FixedTimeEquals(fromTampered, encapsulated.SharedSecret);

                results.Messages.Add($"Encapsulate/decapsulate round trip: {(roundTrip ? "passed" : "FAILED")}");
                results.Messages.Add($"Tampered ciphertext yields a different secret: {(tamperDetected ? "passed" : "FAILED")}");
                success = roundTrip && tamperDetected;

                SecureMemory.SecureClear(encapsulated.SharedSecret);
                SecureMemory.SecureClear(decapsulated);
                SecureMemory.SecureClear(fromTampered);
            }
            else
            {
                byte[] message = "LibEmiddle self-test"u8.ToArray();
                byte[] signature = await SignAsync(keys.Pair.PrivateKey, message);
                bool roundTrip = await VerifyAsync(keys.Pair.PublicKey, message, signature);

                byte[] otherMessage = "LibEmiddle self-test tampered"u8.ToArray();
                bool tamperRejected = !await VerifyAsync(keys.Pair.PublicKey, otherMessage, signature);

                results.Messages.Add($"Sign/verify round trip: {(roundTrip ? "passed" : "FAILED")}");
                results.Messages.Add($"Signature over a different message is rejected: {(tamperRejected ? "passed" : "FAILED")}");
                success = roundTrip && tamperRejected;
            }

            foreach (PostQuantumOperation operation in SupportedOperations)
            {
                results.PerformanceResults[operation] = await EstimatePerformanceAsync(operation);
            }

            results.Success = success;
            return results;
        }

        private IEnumerable<PostQuantumOperation> SupportedOperations => _isKem
            ? [PostQuantumOperation.KeyGeneration, PostQuantumOperation.Encapsulation, PostQuantumOperation.Decapsulation]
            : [PostQuantumOperation.KeyGeneration, PostQuantumOperation.Sign, PostQuantumOperation.Verify];

        private void RequireKem()
        {
            if (!_isKem)
                throw new NotSupportedException($"{_algorithm} is a signature algorithm, not a key encapsulation mechanism.");
        }

        private void RequireSignature()
        {
            if (_isKem)
                throw new NotSupportedException($"{_algorithm} is a key encapsulation mechanism, not a signature algorithm.");
        }

        private void RequireSameAlgorithm(PostQuantumAlgorithm keyAlgorithm)
        {
            if (keyAlgorithm != _algorithm)
                throw new ArgumentException($"Key algorithm {keyAlgorithm} does not match expected {_algorithm}");
        }

        /// <summary>
        /// Disposes a generated key pair's private key when a measurement or self-test is done with it.
        /// </summary>
        private readonly struct PostQuantumPrivateKeyScope(PostQuantumKeyPair pair) : IDisposable
        {
            public PostQuantumKeyPair Pair { get; } = pair;

            public void Dispose() => Pair.PrivateKey.Dispose();
        }
    }
}
