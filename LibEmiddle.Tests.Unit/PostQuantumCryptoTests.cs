using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;
using System.Threading.Tasks;
using LibEmiddle.Abstractions;
using LibEmiddle.Crypto.PostQuantum;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests for <see cref="PostQuantumCryptoFactory"/>: it must describe the implemented
    /// algorithms correctly and must never hand out anything but a working implementation.
    /// These tests do not need platform ML-KEM/ML-DSA support.
    /// </summary>
    [TestClass]
    public class PostQuantumCryptoFactoryTests
    {
        private PostQuantumCryptoFactory _factory;

        [TestInitialize]
        public void Setup()
        {
            _factory = new PostQuantumCryptoFactory();
        }

        [TestMethod]
        public async Task CreateAsync_NoneAlgorithm_ThrowsArgumentException()
        {
            await Assert.ThrowsExceptionAsync<ArgumentException>(
                () => _factory.CreateAsync(PostQuantumAlgorithm.None));
        }

        [TestMethod]
        [DataRow(PostQuantumAlgorithm.Falcon512)]
        [DataRow(PostQuantumAlgorithm.Falcon1024)]
        [DataRow(PostQuantumAlgorithm.SPHINCS_SHA256_256f)]
        [DataRow(PostQuantumAlgorithm.ClassicMcEliece)]
        [DataRow(PostQuantumAlgorithm.HQC)]
        public async Task CreateAsync_UnimplementedAlgorithm_ThrowsInsteadOfReturningAPlaceholder(PostQuantumAlgorithm algorithm)
        {
            await Assert.ThrowsExceptionAsync<NotSupportedException>(() => _factory.CreateAsync(algorithm));
            Assert.IsFalse(_factory.IsAlgorithmAvailable(algorithm));
        }

        [TestMethod]
        public void GetAvailableAlgorithms_MatchesPlatformSupport()
        {
            var available = _factory.GetAvailableAlgorithms().ToList();

            if (PostQuantumPrimitives.IsSupported)
            {
                CollectionAssert.AreEquivalent(
                    new[]
                    {
                        PostQuantumAlgorithm.MlKem512, PostQuantumAlgorithm.MlKem768, PostQuantumAlgorithm.MlKem1024,
                        PostQuantumAlgorithm.MlDsa44, PostQuantumAlgorithm.MlDsa65, PostQuantumAlgorithm.MlDsa87
                    },
                    available);
            }
            else
            {
                Assert.AreEqual(0, available.Count, "Nothing may be advertised that cannot run on this platform.");
            }
        }

        [TestMethod]
        public void IsAlgorithmAvailable_NoneAlgorithm_ReturnsFalse()
        {
            Assert.IsFalse(_factory.IsAlgorithmAvailable(PostQuantumAlgorithm.None));
        }

        [TestMethod]
        [DataRow(128, PostQuantumAlgorithm.MlKem512)]
        [DataRow(192, PostQuantumAlgorithm.MlKem768)]
        [DataRow(256, PostQuantumAlgorithm.MlKem1024)]
        [DataRow(384, PostQuantumAlgorithm.MlKem1024)]
        public void GetRecommendedAlgorithm_ReturnsParameterSetMeetingTheLevel(int securityLevel, PostQuantumAlgorithm expected)
        {
            Assert.AreEqual(expected, _factory.GetRecommendedAlgorithm(securityLevel));
        }

        // FIPS 203 Table 3 and FIPS 204 Table 2. Private key size is the seed size.
        [TestMethod]
        [DataRow(PostQuantumAlgorithm.MlKem512, 800, 64, 768, 32, 0)]
        [DataRow(PostQuantumAlgorithm.MlKem768, 1184, 64, 1088, 32, 0)]
        [DataRow(PostQuantumAlgorithm.MlKem1024, 1568, 64, 1568, 32, 0)]
        [DataRow(PostQuantumAlgorithm.MlDsa44, 1312, 32, 0, 0, 2420)]
        [DataRow(PostQuantumAlgorithm.MlDsa65, 1952, 32, 0, 0, 3309)]
        [DataRow(PostQuantumAlgorithm.MlDsa87, 2592, 32, 0, 0, 4627)]
        public void GetAlgorithmInfo_ReportsStandardSizes(
            PostQuantumAlgorithm algorithm, int publicKey, int privateSeed, int ciphertext, int sharedSecret, int signature)
        {
            PostQuantumAlgorithmInfo info = _factory.GetAlgorithmInfo(algorithm);

            Assert.AreEqual(algorithm, info.Algorithm);
            Assert.IsTrue(info.IsNistApproved);
            Assert.AreEqual(publicKey, info.KeySizes.PublicKeyBytes);
            Assert.AreEqual(privateSeed, info.KeySizes.PrivateKeyBytes);
            Assert.AreEqual(ciphertext, info.KeySizes.CiphertextBytes);
            Assert.AreEqual(sharedSecret, info.KeySizes.SharedSecretBytes);
            Assert.AreEqual(signature, info.KeySizes.SignatureBytes);
        }

        [TestMethod]
        public void GetAlgorithmInfo_UnimplementedAlgorithm_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => _factory.GetAlgorithmInfo(PostQuantumAlgorithm.Falcon512));
        }

        /// <summary>
        /// The domain layer cannot ask the platform for sizes, so it carries its own constants
        /// for the hybrid suite. They must stay equal to the platform's definitions.
        /// </summary>
        [TestMethod]
        public void DomainSizeConstants_MatchThePlatformAlgorithmDefinitions()
        {
            PostQuantumKeySizes kem = PostQuantumPrimitives.GetKeySizes(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeySizes dsa = PostQuantumPrimitives.GetKeySizes(PostQuantumAlgorithm.MlDsa87);

            Assert.AreEqual(Constants.ML_KEM_1024_PUBLIC_KEY_SIZE, kem.PublicKeyBytes);
            Assert.AreEqual(Constants.ML_KEM_1024_PRIVATE_SEED_SIZE, kem.PrivateKeyBytes);
            Assert.AreEqual(Constants.ML_KEM_1024_CIPHERTEXT_SIZE, kem.CiphertextBytes);
            Assert.AreEqual(Constants.ROOT_KEY_SIZE, kem.SharedSecretBytes);
            Assert.AreEqual(Constants.ML_DSA_87_PUBLIC_KEY_SIZE, dsa.PublicKeyBytes);
            Assert.AreEqual(Constants.ML_DSA_87_PRIVATE_SEED_SIZE, dsa.PrivateKeyBytes);
            Assert.AreEqual(Constants.ML_DSA_87_SIGNATURE_SIZE, dsa.SignatureBytes);
        }

        [TestMethod]
        public void DefaultOptions_UseTheCnsa20ParameterSetWithNoFallback()
        {
            var options = PostQuantumOptions.Default();

            Assert.AreEqual(PostQuantumAlgorithm.MlKem1024, options.PreferredAlgorithm);
            Assert.AreEqual(0, options.FallbackAlgorithms.Count, "A fallback is a downgrade and must be opt-in.");
            Assert.AreEqual(0, options.Validate().Count);
        }
    }

    /// <summary>
    /// Tests that the ML-KEM (FIPS 203) and ML-DSA (FIPS 204) implementations do real
    /// cryptography: round trips succeed and, just as importantly, tampered or malformed
    /// input is not accepted. Skipped on platforms without ML-KEM/ML-DSA.
    /// </summary>
    [TestClass]
    public class PostQuantumCryptoTests
    {
        private PostQuantumCryptoFactory _factory;

        [TestInitialize]
        public void Setup()
        {
            PostQuantumTestSupport.RequirePlatformSupport();
            _factory = new PostQuantumCryptoFactory();
        }

        private Task<IPostQuantumCrypto> CreateAsync(PostQuantumAlgorithm algorithm) =>
            _factory.CreateAsync(algorithm, new PostQuantumOptions { PreferredAlgorithm = algorithm, RunSelfTests = false });

        // ---------------------------------------------------------------
        // ML-KEM
        // ---------------------------------------------------------------

        [TestMethod]
        [DataRow(PostQuantumAlgorithm.MlKem512)]
        [DataRow(PostQuantumAlgorithm.MlKem768)]
        [DataRow(PostQuantumAlgorithm.MlKem1024)]
        public async Task Kem_EncapsulateThenDecapsulate_BothSidesGetTheSameSecret(PostQuantumAlgorithm algorithm)
        {
            IPostQuantumCrypto crypto = await CreateAsync(algorithm);
            PostQuantumKeySizes sizes = _factory.GetAlgorithmInfo(algorithm).KeySizes;
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();

            KemResult encapsulated = await crypto.EncapsulateAsync(pair.PublicKey);
            byte[] decapsulated = await crypto.DecapsulateAsync(pair.PrivateKey, encapsulated.Ciphertext);

            Assert.AreEqual(sizes.PublicKeyBytes, pair.PublicKey.KeyData.Length);
            Assert.AreEqual(sizes.PrivateKeyBytes, pair.PrivateKey.GetKeyDataCopy().Length);
            Assert.AreEqual(sizes.CiphertextBytes, encapsulated.Ciphertext.Length);
            Assert.AreEqual(sizes.SharedSecretBytes, encapsulated.SharedSecret.Length);
            CollectionAssert.AreEqual(encapsulated.SharedSecret, decapsulated,
                "The decapsulating side must recover exactly the secret the encapsulating side produced.");
        }

        [TestMethod]
        public async Task Kem_TamperedCiphertext_DoesNotYieldTheSendersSecret()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            KemResult encapsulated = await crypto.EncapsulateAsync(pair.PublicKey);

            byte[] tampered = (byte[])encapsulated.Ciphertext.Clone();
            tampered[100] ^= 0x01;
            byte[] fromTampered = await crypto.DecapsulateAsync(pair.PrivateKey, tampered);

            // ML-KEM rejects implicitly: it returns a secret, but an unrelated one.
            Assert.IsNotNull(fromTampered);
            CollectionAssert.AreNotEqual(encapsulated.SharedSecret, fromTampered);
        }

        [TestMethod]
        public async Task Kem_DecapsulateWithADifferentPrivateKey_DoesNotYieldTheSendersSecret()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair intended = await crypto.GenerateKeyPairAsync();
            PostQuantumKeyPair other = await crypto.GenerateKeyPairAsync();
            KemResult encapsulated = await crypto.EncapsulateAsync(intended.PublicKey);

            byte[] fromOther = await crypto.DecapsulateAsync(other.PrivateKey, encapsulated.Ciphertext);

            CollectionAssert.AreNotEqual(encapsulated.SharedSecret, fromOther);
        }

        [TestMethod]
        public async Task Kem_EncapsulatingTwiceToTheSameKey_ProducesIndependentSecrets()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();

            KemResult first = await crypto.EncapsulateAsync(pair.PublicKey);
            KemResult second = await crypto.EncapsulateAsync(pair.PublicKey);

            CollectionAssert.AreNotEqual(first.Ciphertext, second.Ciphertext);
            CollectionAssert.AreNotEqual(first.SharedSecret, second.SharedSecret);
        }

        [TestMethod]
        public async Task Kem_WrongLengthCiphertext_ReturnsNull()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();

            Assert.IsNull(await crypto.DecapsulateAsync(pair.PrivateKey, new byte[10]));
        }

        [TestMethod]
        public async Task Kem_MalformedPublicKey_IsRejected()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);

            // Right length, but every coefficient is out of range: fails the FIPS 203 modulus check.
            byte[] outOfRange = Enumerable.Repeat((byte)0xFF, Constants.ML_KEM_1024_PUBLIC_KEY_SIZE).ToArray();
            var malformed = new PostQuantumPublicKey { Algorithm = PostQuantumAlgorithm.MlKem1024, KeyData = outOfRange, KeyId = "x" };

            var ex = await Assert.ThrowsExceptionAsync<LibEmiddleException>(() => crypto.EncapsulateAsync(malformed));
            Assert.AreEqual(LibEmiddleErrorCode.InvalidKey, ex.ErrorCode);
            Assert.IsFalse(PostQuantumPrimitives.ValidateKemPublicKey(PostQuantumAlgorithm.MlKem1024, outOfRange));
            Assert.IsFalse(PostQuantumPrimitives.ValidateKemPublicKey(PostQuantumAlgorithm.MlKem1024, new byte[100]));
        }

        [TestMethod]
        public async Task Kem_KeyOfAnotherParameterSet_ThrowsArgumentException()
        {
            IPostQuantumCrypto crypto768 = await CreateAsync(PostQuantumAlgorithm.MlKem768);
            IPostQuantumCrypto crypto1024 = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair pair768 = await crypto768.GenerateKeyPairAsync();

            await Assert.ThrowsExceptionAsync<ArgumentException>(() => crypto1024.EncapsulateAsync(pair768.PublicKey));
        }

        // ---------------------------------------------------------------
        // ML-DSA
        // ---------------------------------------------------------------

        [TestMethod]
        [DataRow(PostQuantumAlgorithm.MlDsa44)]
        [DataRow(PostQuantumAlgorithm.MlDsa65)]
        [DataRow(PostQuantumAlgorithm.MlDsa87)]
        public async Task Signature_SignThenVerify_Succeeds(PostQuantumAlgorithm algorithm)
        {
            IPostQuantumCrypto crypto = await CreateAsync(algorithm);
            PostQuantumKeySizes sizes = _factory.GetAlgorithmInfo(algorithm).KeySizes;
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            byte[] message = "attack at dawn"u8.ToArray();

            byte[] signature = await crypto.SignAsync(pair.PrivateKey, message);

            Assert.AreEqual(sizes.SignatureBytes, signature.Length);
            Assert.IsTrue(await crypto.VerifyAsync(pair.PublicKey, message, signature));
        }

        [TestMethod]
        public async Task Signature_OverADifferentMessage_IsRejected()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            byte[] signature = await crypto.SignAsync(pair.PrivateKey, "attack at dawn"u8.ToArray());

            Assert.IsFalse(await crypto.VerifyAsync(pair.PublicKey, "attack at dusk"u8.ToArray(), signature));
        }

        [TestMethod]
        public async Task Signature_Tampered_IsRejected()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            byte[] message = "attack at dawn"u8.ToArray();
            byte[] signature = await crypto.SignAsync(pair.PrivateKey, message);

            signature[signature.Length / 2] ^= 0x01;

            Assert.IsFalse(await crypto.VerifyAsync(pair.PublicKey, message, signature));
        }

        [TestMethod]
        public async Task Signature_FromAnotherKey_IsRejected()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair signer = await crypto.GenerateKeyPairAsync();
            PostQuantumKeyPair other = await crypto.GenerateKeyPairAsync();
            byte[] message = "attack at dawn"u8.ToArray();
            byte[] signature = await crypto.SignAsync(signer.PrivateKey, message);

            Assert.IsFalse(await crypto.VerifyAsync(other.PublicKey, message, signature));
        }

        /// <summary>
        /// The stub this implementation replaced returned true for any signature of the right
        /// length. Random bytes of the right length must not verify.
        /// </summary>
        [TestMethod]
        public async Task Signature_RandomBytesOfTheRightLength_AreRejected()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            byte[] forged = System.Security.Cryptography.RandomNumberGenerator.GetBytes(Constants.ML_DSA_87_SIGNATURE_SIZE);

            Assert.IsFalse(await crypto.VerifyAsync(pair.PublicKey, "attack at dawn"u8.ToArray(), forged));
        }

        [TestMethod]
        public async Task Signature_WrongLengthSignatureOrKey_ReturnsFalseWithoutThrowing()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();
            byte[] message = "attack at dawn"u8.ToArray();
            byte[] signature = await crypto.SignAsync(pair.PrivateKey, message);
            var shortKey = new PostQuantumPublicKey { Algorithm = PostQuantumAlgorithm.MlDsa87, KeyData = new byte[32], KeyId = "x" };

            Assert.IsFalse(await crypto.VerifyAsync(pair.PublicKey, message, new byte[64]));
            Assert.IsFalse(await crypto.VerifyAsync(pair.PublicKey, message, Array.Empty<byte>()));
            Assert.IsFalse(await crypto.VerifyAsync(shortKey, message, signature));
        }

        [TestMethod]
        public void Signature_PublicKeyDerivedFromSeed_MatchesTheGeneratedPublicKey()
        {
            KeyPair generated = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87);

            byte[] derived = PostQuantumPrimitives.DeriveSignaturePublicKey(PostQuantumAlgorithm.MlDsa87, generated.PrivateKey);

            CollectionAssert.AreEqual(generated.PublicKey, derived);
        }

        // ---------------------------------------------------------------
        // Misuse and self-test
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task OperationsOfTheOtherKind_ThrowNotSupported()
        {
            IPostQuantumCrypto kem = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            IPostQuantumCrypto dsa = await CreateAsync(PostQuantumAlgorithm.MlDsa87);
            PostQuantumKeyPair kemPair = await kem.GenerateKeyPairAsync();
            PostQuantumKeyPair dsaPair = await dsa.GenerateKeyPairAsync();

            await Assert.ThrowsExceptionAsync<NotSupportedException>(() => kem.SignAsync(kemPair.PrivateKey, new byte[1]));
            await Assert.ThrowsExceptionAsync<NotSupportedException>(() => dsa.EncapsulateAsync(dsaPair.PublicKey));
        }

        [TestMethod]
        public async Task HybridKeyAgreement_IsNotSupported()
        {
            IPostQuantumCrypto crypto = await CreateAsync(PostQuantumAlgorithm.MlKem1024);
            PostQuantumKeyPair pair = await crypto.GenerateKeyPairAsync();

            // It must refuse rather than return a value that two parties could never agree on.
            await Assert.ThrowsExceptionAsync<NotSupportedException>(
                () => crypto.HybridKeyAgreementAsync(new byte[32], pair.PrivateKey, new byte[32], pair.PublicKey));
        }

        [TestMethod]
        [DataRow(PostQuantumAlgorithm.MlKem1024)]
        [DataRow(PostQuantumAlgorithm.MlDsa87)]
        public async Task RunSelfTestAsync_PassesAndDoesNotIdentifyAsAStub(PostQuantumAlgorithm algorithm)
        {
            IPostQuantumCrypto crypto = await CreateAsync(algorithm);

            PostQuantumTestResults results = await crypto.RunSelfTestAsync();

            Assert.IsTrue(results.Success, string.Join("; ", results.Messages));
            Assert.IsFalse(results.Metadata.ContainsKey("IsStub"));
            Assert.AreEqual(3, results.PerformanceResults.Count);
        }

        [TestMethod]
        public async Task CreateAsync_WithSelfTestsEnabled_ReturnsAWorkingInstance()
        {
            IPostQuantumCrypto crypto = await _factory.CreateAsync(PostQuantumAlgorithm.MlKem1024);

            Assert.AreEqual(PostQuantumAlgorithm.MlKem1024, crypto.Algorithm);
            Assert.AreEqual(256, crypto.SecurityLevel);
            Assert.IsTrue(crypto.IsNistApproved);
        }
    }
}
