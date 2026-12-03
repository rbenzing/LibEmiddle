using LibEmiddle.Abstractions;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Core;

namespace LibEmiddle.Crypto.PostQuantum
{
    /// <summary>
    /// Creates post-quantum cryptography implementations for the ML-KEM (FIPS 203) and
    /// ML-DSA (FIPS 204) parameter sets.
    /// </summary>
    /// <remarks>
    /// Every instance this factory returns performs real cryptography through the operating
    /// system's cryptographic library. An algorithm that is not implemented, or a platform
    /// without ML-KEM/ML-DSA, results in an exception — never in a placeholder.
    /// </remarks>
    public class PostQuantumCryptoFactory : IPostQuantumCryptoFactory
    {
        private static readonly PostQuantumAlgorithm[] ImplementedAlgorithms =
        [
            PostQuantumAlgorithm.MlKem512,
            PostQuantumAlgorithm.MlKem768,
            PostQuantumAlgorithm.MlKem1024,
            PostQuantumAlgorithm.MlDsa44,
            PostQuantumAlgorithm.MlDsa65,
            PostQuantumAlgorithm.MlDsa87
        ];

        private static readonly Dictionary<PostQuantumAlgorithm, PostQuantumAlgorithmInfo> AlgorithmRegistry =
            ImplementedAlgorithms.ToDictionary(algorithm => algorithm, CreateAlgorithmInfo);

        /// <summary>
        /// Gets the algorithms that can actually be used on this platform: the implemented
        /// parameter sets when the platform provides ML-KEM and ML-DSA, otherwise none.
        /// </summary>
        public IEnumerable<PostQuantumAlgorithm> GetAvailableAlgorithms()
        {
            return PostQuantumPrimitives.IsSupported
                ? ImplementedAlgorithms.ToArray()
                : Array.Empty<PostQuantumAlgorithm>();
        }

        /// <exception cref="ArgumentException">If <paramref name="algorithm"/> is <see cref="PostQuantumAlgorithm.None"/> or the options are invalid.</exception>
        /// <exception cref="NotSupportedException">If the algorithm is not implemented or the platform lacks ML-KEM/ML-DSA.</exception>
        /// <exception cref="InvalidOperationException">If the requested self-tests fail.</exception>
        public async Task<IPostQuantumCrypto> CreateAsync(PostQuantumAlgorithm algorithm, PostQuantumOptions? options = null)
        {
            if (algorithm == PostQuantumAlgorithm.None)
            {
                throw new ArgumentException("Cannot create post-quantum crypto for algorithm 'None'");
            }

            if (!AlgorithmRegistry.ContainsKey(algorithm))
            {
                throw new NotSupportedException($"Post-quantum algorithm {algorithm} is not implemented.");
            }

            if (!PostQuantumPrimitives.IsSupported)
            {
                throw new NotSupportedException(PostQuantumPrimitives.UnsupportedPlatformMessage);
            }

            options ??= PostQuantumOptions.Default();

            // Validate options
            var validationErrors = options.Validate();
            if (validationErrors.Count > 0)
            {
                throw new ArgumentException($"Invalid options: {string.Join(", ", validationErrors)}");
            }

            var implementation = new PlatformPostQuantumCrypto(algorithm, options);

            // Run self-tests if requested
            if (options.RunSelfTests)
            {
                var testResults = await implementation.RunSelfTestAsync();
                if (!testResults.Success)
                {
                    LoggingManager.LogError(nameof(PostQuantumCryptoFactory),
                        $"Self-tests failed for algorithm {algorithm}: {string.Join("; ", testResults.Messages)}");
                    throw new InvalidOperationException($"Self-tests failed for algorithm {algorithm}");
                }
            }

            return implementation;
        }

        /// <summary>
        /// Returns the ML-KEM parameter set that meets <paramref name="securityLevel"/>.
        /// CNSA 2.0 requires 256 bits, which selects ML-KEM-1024.
        /// </summary>
        /// <param name="securityLevel">Required classical security strength in bits.</param>
        /// <param name="performanceProfile">Not used: the security level alone determines the parameter set.</param>
        public PostQuantumAlgorithm GetRecommendedAlgorithm(int securityLevel = 128, PostQuantumPerformance performanceProfile = PostQuantumPerformance.Balanced)
        {
            return securityLevel switch
            {
                <= 128 => PostQuantumAlgorithm.MlKem512,
                <= 192 => PostQuantumAlgorithm.MlKem768,
                _ => PostQuantumAlgorithm.MlKem1024
            };
        }

        public bool IsAlgorithmAvailable(PostQuantumAlgorithm algorithm)
        {
            return PostQuantumPrimitives.IsSupported && AlgorithmRegistry.ContainsKey(algorithm);
        }

        /// <exception cref="ArgumentException">If the algorithm is not implemented.</exception>
        public PostQuantumAlgorithmInfo GetAlgorithmInfo(PostQuantumAlgorithm algorithm)
        {
            if (AlgorithmRegistry.TryGetValue(algorithm, out var info))
            {
                return info;
            }

            throw new ArgumentException($"Post-quantum algorithm {algorithm} is not implemented.");
        }

        /// <summary>
        /// Measures one run of each requested operation for each algorithm. Operations an
        /// algorithm does not perform (for example signing with a KEM) are left out.
        /// </summary>
        /// <param name="algorithms">Algorithms to compare.</param>
        /// <param name="operations">Operations to measure.</param>
        /// <returns>The measurements, per algorithm and operation.</returns>
        public async Task<Dictionary<PostQuantumAlgorithm, Dictionary<PostQuantumOperation, OperationMetrics>>>
            GetPerformanceComparisonAsync(
                IEnumerable<PostQuantumAlgorithm> algorithms,
                IEnumerable<PostQuantumOperation> operations)
        {
            var results = new Dictionary<PostQuantumAlgorithm, Dictionary<PostQuantumOperation, OperationMetrics>>();
            var requestedOperations = operations.ToList();

            foreach (var algorithm in algorithms)
            {
                if (!IsAlgorithmAvailable(algorithm)) continue;

                var crypto = new PlatformPostQuantumCrypto(algorithm);
                var supportedOperations = GetAlgorithmInfo(algorithm).SupportedOperations;
                var algorithmResults = new Dictionary<PostQuantumOperation, OperationMetrics>();

                foreach (var operation in requestedOperations.Where(supportedOperations.Contains))
                {
                    algorithmResults[operation] = await crypto.EstimatePerformanceAsync(operation);
                }

                results[algorithm] = algorithmResults;
            }

            return results;
        }

        /// <summary>
        /// Suggests the best available algorithm for specific constraints.
        /// </summary>
        /// <param name="constraints">Performance and security constraints.</param>
        /// <returns>Suggested algorithm and reasoning.</returns>
        public AlgorithmSuggestion SuggestAlgorithm(PostQuantumConstraints constraints)
        {
            var candidates = GetAvailableAlgorithms()
                .Where(alg => {
                    var info = GetAlgorithmInfo(alg);
                    return info.SecurityLevel >= constraints.MinimumSecurityLevel &&
                           info.KeySizes.PublicKeyBytes <= constraints.MaxKeySize &&
                           info.KeySizes.SignatureBytes <= constraints.MaxSignatureSize &&
                           (!constraints.RequireNistApproved || info.IsNistApproved);
                })
                .ToList();

            if (candidates.Count == 0)
            {
                return new AlgorithmSuggestion
                {
                    Algorithm = PostQuantumAlgorithm.None,
                    Reasoning = "No algorithms meet the specified constraints",
                    Confidence = 0.0
                };
            }

            // Score algorithms based on constraints
            var scored = candidates.Select(alg => {
                var info = GetAlgorithmInfo(alg);
                var score = CalculateAlgorithmScore(info, constraints);
                return new { Algorithm = alg, Info = info, Score = score };
            }).OrderByDescending(x => x.Score).ToList();

            var best = scored[0];

            return new AlgorithmSuggestion
            {
                Algorithm = best.Algorithm,
                Reasoning = GenerateRecommendationReasoning(best.Algorithm, best.Info, constraints),
                Confidence = best.Score,
                Alternatives = scored.Skip(1).Take(2).Select(x => x.Algorithm).ToList()
            };
        }

        /// <summary>
        /// The classical security strength, in bits, conventionally associated with each
        /// implemented parameter set's NIST security category.
        /// </summary>
        internal static int GetSecurityLevel(PostQuantumAlgorithm algorithm) => algorithm switch
        {
            PostQuantumAlgorithm.MlKem512 or PostQuantumAlgorithm.MlDsa44 => 128,
            PostQuantumAlgorithm.MlKem768 or PostQuantumAlgorithm.MlDsa65 => 192,
            PostQuantumAlgorithm.MlKem1024 or PostQuantumAlgorithm.MlDsa87 => 256,
            _ => throw new ArgumentException($"Post-quantum algorithm {algorithm} is not implemented.")
        };

        private static PostQuantumAlgorithmInfo CreateAlgorithmInfo(PostQuantumAlgorithm algorithm)
        {
            bool isKem = PostQuantumPrimitives.IsKem(algorithm);
            int securityLevel = GetSecurityLevel(algorithm);

            return new PostQuantumAlgorithmInfo
            {
                Algorithm = algorithm,
                Name = algorithm switch
                {
                    PostQuantumAlgorithm.MlKem512 => "ML-KEM-512",
                    PostQuantumAlgorithm.MlKem768 => "ML-KEM-768",
                    PostQuantumAlgorithm.MlKem1024 => "ML-KEM-1024",
                    PostQuantumAlgorithm.MlDsa44 => "ML-DSA-44",
                    PostQuantumAlgorithm.MlDsa65 => "ML-DSA-65",
                    _ => "ML-DSA-87"
                },
                Description = isKem
                    ? "Module-lattice key encapsulation mechanism (FIPS 203)"
                    : "Module-lattice digital signature algorithm (FIPS 204)",
                IsNistApproved = true,
                SecurityLevel = securityLevel,
                PerformanceProfile = securityLevel switch
                {
                    128 => PostQuantumPerformance.Speed,
                    192 => PostQuantumPerformance.Balanced,
                    _ => PostQuantumPerformance.Conservative
                },
                // Sizes come from the platform's own algorithm definitions; private key size is the seed size.
                KeySizes = PostQuantumPrimitives.GetKeySizes(algorithm),
                SupportedOperations = isKem
                    ? [PostQuantumOperation.KeyGeneration, PostQuantumOperation.Encapsulation, PostQuantumOperation.Decapsulation]
                    : [PostQuantumOperation.KeyGeneration, PostQuantumOperation.Sign, PostQuantumOperation.Verify]
            };
        }

        private static double CalculateAlgorithmScore(PostQuantumAlgorithmInfo info, PostQuantumConstraints constraints)
        {
            double score = 1.0;

            // Prefer NIST-approved algorithms
            if (info.IsNistApproved) score += 0.3;

            // Prefer matching performance profile
            if (info.PerformanceProfile == constraints.PreferredPerformance) score += 0.2;

            // Penalize oversized keys/signatures
            if (info.KeySizes.PublicKeyBytes > constraints.MaxKeySize * 0.8) score -= 0.1;
            if (info.KeySizes.SignatureBytes > constraints.MaxSignatureSize * 0.8) score -= 0.1;

            // Prefer higher security (but not excessively so)
            var securityBonus = Math.Min(0.2, (info.SecurityLevel - constraints.MinimumSecurityLevel) / 128.0 * 0.1);
            score += securityBonus;

            return Math.Max(0.0, Math.Min(1.0, score));
        }

        private static string GenerateRecommendationReasoning(PostQuantumAlgorithm algorithm, PostQuantumAlgorithmInfo info, PostQuantumConstraints constraints)
        {
            var reasons = new List<string>();

            if (info.IsNistApproved)
                reasons.Add("NIST-approved");

            if (info.SecurityLevel >= constraints.MinimumSecurityLevel)
                reasons.Add($"meets {constraints.MinimumSecurityLevel}-bit security requirement");

            if (info.PerformanceProfile == constraints.PreferredPerformance)
                reasons.Add($"matches {constraints.PreferredPerformance} performance profile");

            if (info.KeySizes.PublicKeyBytes <= constraints.MaxKeySize)
                reasons.Add("acceptable key size");

            return $"Recommended {algorithm}: {string.Join(", ", reasons)}";
        }
    }

}
