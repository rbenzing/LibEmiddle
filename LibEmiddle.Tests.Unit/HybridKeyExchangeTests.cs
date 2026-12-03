using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Crypto.PostQuantum;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;

namespace LibEmiddle.Tests.Unit
{
    /// <summary>
    /// Tests for the hybrid cipher suite (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87,
    /// HKDF-SHA-512): the handshake works, and every way of tampering with it or talking
    /// an endpoint down to the classical suite is refused.
    /// Skipped on platforms without ML-KEM/ML-DSA.
    /// </summary>
    [TestClass]
    public class HybridKeyExchangeTests
    {
        private const CipherSuite Hybrid = CipherSuite.HybridMlKem1024MlDsa87;

        private CryptoProvider _cryptoProvider;
        private DoubleRatchetProtocol _doubleRatchet;
        private X3DHProtocol _alice;
        private X3DHProtocol _bob;
        private X3DHProtocol _classical;
        private KeyPair _aliceIdentity;
        private KeyPair _bobIdentity;

        [TestInitialize]
        public void Setup()
        {
            PostQuantumTestSupport.RequirePlatformSupport();

            _cryptoProvider = new CryptoProvider();
            _doubleRatchet = new DoubleRatchetProtocol();
            _alice = PostQuantumTestSupport.CreateHybridProtocol(_cryptoProvider);
            _bob = PostQuantumTestSupport.CreateHybridProtocol(_cryptoProvider);
            _classical = new X3DHProtocol(_cryptoProvider);
            _aliceIdentity = Sodium.GenerateEd25519KeyPair();
            _bobIdentity = Sodium.GenerateEd25519KeyPair();
        }

        [TestCleanup]
        public void Cleanup()
        {
            _cryptoProvider?.Dispose();
        }

        // ---------------------------------------------------------------
        // The handshake works
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task Handshake_BothSidesDeriveTheSameKey()
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);

            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);
            byte[] bobKey = await _bob.EstablishSessionAsReceiverAsync(alice.MessageDataToSend, bobBundle);

            CollectionAssert.AreEqual(alice.SharedKey, bobKey);
            Assert.AreEqual(Hybrid, alice.MessageDataToSend.CipherSuite);
            Assert.AreEqual(bobBundle.PostQuantumPreKeyId, alice.MessageDataToSend.RecipientPostQuantumPreKeyId);
            Assert.AreEqual(Constants.ML_KEM_1024_CIPHERTEXT_SIZE, alice.MessageDataToSend.PostQuantumCiphertext.Length);
            Assert.IsTrue(alice.MessageDataToSend.RecipientOneTimePreKeyId.HasValue, "A one-time prekey was available and should be used.");
        }

        [TestMethod]
        public async Task Handshake_WithoutOneTimePreKeys_BothSidesDeriveTheSameKey()
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 1);
            X3DHPublicBundle published = bobBundle.ToPublicBundle();
            published.OneTimePreKeys.Clear(); // e.g. the server has handed them all out
            published.OneTimePreKeyIds.Clear();

            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(published, _aliceIdentity);
            byte[] bobKey = await _bob.EstablishSessionAsReceiverAsync(alice.MessageDataToSend, bobBundle);

            Assert.IsNull(alice.MessageDataToSend.RecipientOneTimePreKeyId);
            CollectionAssert.AreEqual(alice.SharedKey, bobKey);
        }

        [TestMethod]
        public async Task Handshake_EveryRunYieldsADifferentKey()
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            X3DHPublicBundle published = bobBundle.ToPublicBundle();

            SenderSessionResult first = await _alice.InitiateSessionAsSenderAsync(published, _aliceIdentity);
            SenderSessionResult second = await _alice.InitiateSessionAsSenderAsync(published, _aliceIdentity);

            CollectionAssert.AreNotEqual(first.SharedKey, second.SharedKey);
        }

        /// <summary>
        /// The session key must depend on the ML-KEM secret, not just on X25519: if the
        /// ML-KEM ciphertext is altered in transit the two sides must not end up with the
        /// same key. (ML-KEM does not report the tampering; the key mismatch does.)
        /// </summary>
        [TestMethod]
        public async Task Handshake_TamperedMlKemCiphertext_ReceiverDerivesADifferentKey()
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);

            alice.MessageDataToSend.PostQuantumCiphertext[7] ^= 0x01;
            byte[] bobKey = await _bob.EstablishSessionAsReceiverAsync(alice.MessageDataToSend, bobBundle);

            CollectionAssert.AreNotEqual(alice.SharedKey, bobKey);
        }

        [TestMethod]
        public async Task Session_MessagesFlowBothWaysAcrossRatchetSteps()
        {
            var (aliceSession, bobSession) = await EstablishSessionsAsync();

            Assert.AreEqual(Hybrid, aliceSession.CipherSuite);
            Assert.AreEqual(Hybrid, bobSession.CipherSuite);

            // Several round trips force DH ratchet steps in both directions.
            for (int round = 0; round < 3; round++)
            {
                (aliceSession, bobSession) = ExchangeAndAssert(aliceSession, bobSession, $"alice to bob {round}");
                (bobSession, aliceSession) = ExchangeAndAssert(bobSession, aliceSession, $"bob to alice {round}");
            }

            Assert.AreEqual(Hybrid, aliceSession.CipherSuite, "The suite must survive every ratchet step.");
            Assert.AreEqual(Hybrid, bobSession.CipherSuite);
        }

        /// <summary>
        /// The receiver must not be able to decrypt if the handshake it processed was not the
        /// one the sender performed: here the ML-KEM ciphertext was altered in transit.
        /// </summary>
        [TestMethod]
        public async Task Session_TamperedHandshake_FirstMessageFailsToDecrypt()
        {
            var adapterAlice = new ProtocolAdapter(_alice, _doubleRatchet, _cryptoProvider);
            var adapterBob = new ProtocolAdapter(_bob, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            string sessionId = Guid.NewGuid().ToString();

            var (aliceSession, initialMessage) = await adapterAlice.PrepareSenderSessionAsync(
                bobBundle.ToPublicBundle(), _aliceIdentity, sessionId);
            initialMessage.PostQuantumCiphertext[0] ^= 0x01;
            DoubleRatchetSession bobSession = await adapterBob.PrepareReceiverSessionAsync(initialMessage, bobBundle, sessionId);

            var (_, encrypted) = _doubleRatchet.Encrypt(aliceSession, "hello");

            var ex = Assert.ThrowsException<LibEmiddleException>(() => _doubleRatchet.Decrypt(bobSession, encrypted));
            Assert.AreEqual(LibEmiddleErrorCode.DecryptionFailed, ex.ErrorCode);
        }

        [TestMethod]
        public async Task Session_PersistedAndReloaded_KeepsItsSuiteAndStillDecrypts()
        {
            string storagePath = Path.Combine(Path.GetTempPath(), $"LibEmiddle_Hybrid_{Guid.NewGuid()}");
            Directory.CreateDirectory(storagePath);

            try
            {
                using var storageCrypto = new CryptoProvider(Path.Combine(storagePath, "Keys"));
                using var persistence = new SessionPersistenceManager(storageCrypto, storagePath);
                var (aliceSession, bobSession) = await EstablishSessionsAsync();
                var bobChat = new ChatSession(bobSession, _aliceIdentity.PublicKey, _bobIdentity.PublicKey, _doubleRatchet);

                Assert.IsTrue(await persistence.SaveChatSessionAsync(bobChat));
                ChatSession reloaded = await persistence.LoadChatSessionAsync(bobSession.SessionId, _doubleRatchet);

                Assert.IsNotNull(reloaded);
                Assert.AreEqual(Hybrid, reloaded.GetCryptoSessionState().CipherSuite,
                    "A reloaded session that fell back to the classical suite could not decrypt anything.");

                var (_, encrypted) = _doubleRatchet.Encrypt(aliceSession, "after reload");
                await reloaded.ActivateAsync();
                Assert.AreEqual("after reload", await reloaded.DecryptAsync(encrypted));
            }
            finally
            {
                Directory.Delete(storagePath, recursive: true);
            }
        }

        // ---------------------------------------------------------------
        // Key exchange message format
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task KeyExchangeMessage_RoundTripsThroughMailboxMetadata()
        {
            var adapter = new ProtocolAdapter(_alice, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);

            MailboxMessage message = adapter.CreateKeyExchangeMessage(
                alice.MessageDataToSend, _bobIdentity.PublicKey, _aliceIdentity.PublicKey);
            InitialMessageData extracted = adapter.ExtractInitialMessageData(message);

            Assert.IsNotNull(extracted);
            Assert.AreEqual(Hybrid, extracted.CipherSuite);
            Assert.AreEqual(alice.MessageDataToSend.RecipientPostQuantumPreKeyId, extracted.RecipientPostQuantumPreKeyId);
            CollectionAssert.AreEqual(alice.MessageDataToSend.PostQuantumCiphertext, extracted.PostQuantumCiphertext);

            byte[] bobKey = await _bob.EstablishSessionAsReceiverAsync(extracted, bobBundle);
            CollectionAssert.AreEqual(alice.SharedKey, bobKey);
        }

        [TestMethod]
        [DataRow("CipherSuite", "9", DisplayName = "unknown suite")]
        [DataRow("CipherSuite", "hybrid", DisplayName = "non-numeric suite")]
        [DataRow("PostQuantumPreKeyId", "0", DisplayName = "zero ML-KEM prekey id")]
        [DataRow("PostQuantumPreKeyId", "-1", DisplayName = "negative ML-KEM prekey id")]
        [DataRow("PostQuantumCiphertext", "AAAA", DisplayName = "truncated ML-KEM ciphertext")]
        public async Task KeyExchangeMessage_WithBadSuiteField_IsRejected(string key, string value)
        {
            var adapter = new ProtocolAdapter(_alice, _doubleRatchet, _cryptoProvider);
            MailboxMessage message = await CreateHybridKeyExchangeMessageAsync(adapter);

            message.Metadata[key] = value;

            Assert.IsNull(adapter.ExtractInitialMessageData(message));
        }

        /// <summary>
        /// Stripping the suite fields turns the message into what looks like a classical
        /// handshake. A hybrid endpoint must refuse to complete it.
        /// </summary>
        [TestMethod]
        public async Task KeyExchangeMessage_StrippedToClassical_IsRefusedByAHybridReceiver()
        {
            var adapter = new ProtocolAdapter(_alice, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);
            MailboxMessage message = adapter.CreateKeyExchangeMessage(
                alice.MessageDataToSend, _bobIdentity.PublicKey, _aliceIdentity.PublicKey);

            message.Metadata.Remove("CipherSuite");
            message.Metadata.Remove("PostQuantumPreKeyId");
            message.Metadata.Remove("PostQuantumCiphertext");
            InitialMessageData stripped = adapter.ExtractInitialMessageData(message);

            Assert.IsNotNull(stripped, "Without suite fields the message parses as a classical handshake.");
            Assert.AreEqual(CipherSuite.Classical, stripped.CipherSuite);
            await Assert.ThrowsExceptionAsync<CryptographicException>(
                () => _bob.EstablishSessionAsReceiverAsync(stripped, bobBundle));
        }

        [TestMethod]
        public async Task KeyExchangeMessage_Classical_CarriesNoSuiteFields()
        {
            var adapter = new ProtocolAdapter(_classical, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle bobBundle = await _classical.CreateKeyBundleAsync(_bobIdentity, 3);
            SenderSessionResult alice = await _classical.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);

            MailboxMessage message = adapter.CreateKeyExchangeMessage(
                alice.MessageDataToSend, _bobIdentity.PublicKey, _aliceIdentity.PublicKey);

            Assert.IsFalse(message.Metadata.Keys.Any(k => k.Contains("CipherSuite") || k.Contains("PostQuantum")),
                "A classical key exchange message must keep the protocol 2.0 format.");
        }

        // ---------------------------------------------------------------
        // Bundle validation: nothing in a hybrid bundle can be changed
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task Bundle_Untampered_Validates()
        {
            X3DHPublicBundle bundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            Assert.AreEqual(Hybrid, bundle.CipherSuite);
            Assert.IsTrue(await _alice.ValidateKeyBundleAsync(bundle));
        }

        [TestMethod]
        [DataRow("ProtocolVersion")]
        [DataRow("CreationTimestamp")]
        [DataRow("SignedPreKeyId")]
        [DataRow("SignedPreKey")]
        [DataRow("PostQuantumPreKeyId")]
        [DataRow("PostQuantumPreKey")]
        [DataRow("PostQuantumIdentityKey")]
        [DataRow("IdentityKey")]
        [DataRow("SignedPreKeySignature")]
        [DataRow("PostQuantumSignature")]
        [DataRow("PostQuantumSignatureWrongLength")]
        [DataRow("PostQuantumSignatureMissing")]
        [DataRow("PostQuantumPreKeyOutOfRange")]
        public async Task Bundle_WithAnyFieldChanged_IsRejected(string field)
        {
            X3DHPublicBundle bundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            switch (field)
            {
                case "ProtocolVersion": bundle.ProtocolVersion = "2.9"; break;
                case "CreationTimestamp": bundle.CreationTimestamp -= 1000; break;
                case "SignedPreKeyId": bundle.SignedPreKeyId ^= 1; break;
                case "SignedPreKey": bundle.SignedPreKey = Sodium.GenerateX25519KeyPair().PublicKey; break;
                case "PostQuantumPreKeyId": bundle.PostQuantumPreKeyId ^= 1; break;
                case "PostQuantumPreKey":
                    bundle.PostQuantumPreKey = PostQuantumPrimitives.GenerateKemKeyPair(PostQuantumAlgorithm.MlKem1024).PublicKey;
                    break;
                case "PostQuantumIdentityKey":
                    bundle.PostQuantumIdentityKey = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87).PublicKey;
                    break;
                case "IdentityKey": bundle.IdentityKey = Sodium.GenerateEd25519KeyPair().PublicKey; break;
                case "SignedPreKeySignature": bundle.SignedPreKeySignature[10] ^= 0x01; break;
                case "PostQuantumSignature": bundle.PostQuantumSignature[10] ^= 0x01; break;
                case "PostQuantumSignatureWrongLength": bundle.PostQuantumSignature = new byte[64]; break;
                case "PostQuantumSignatureMissing": bundle.PostQuantumSignature = null; break;
                case "PostQuantumPreKeyOutOfRange":
                    bundle.PostQuantumPreKey = Enumerable.Repeat((byte)0xFF, Constants.ML_KEM_1024_PUBLIC_KEY_SIZE).ToArray();
                    break;
                default: Assert.Fail($"Unknown field {field}"); break;
            }

            Assert.IsFalse(await _alice.ValidateKeyBundleAsync(bundle), $"A bundle with a changed {field} must not validate.");
            await Assert.ThrowsExceptionAsync<ArgumentException>(
                () => _alice.InitiateSessionAsSenderAsync(bundle, _aliceIdentity));
        }

        /// <summary>
        /// An attacker who could forge Ed25519 signatures still cannot swap in their own
        /// ML-DSA identity: the ML-DSA signature would verify, but only under a key the
        /// Ed25519 signature does not cover. And the reverse: both signatures are required.
        /// </summary>
        [TestMethod]
        public async Task Bundle_WithAttackersOwnMlDsaIdentityAndSignature_IsRejected()
        {
            X3DHPublicBundle bundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            KeyPair attacker = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87);

            bundle.PostQuantumIdentityKey = attacker.PublicKey;
            byte[] transcript = HybridHandshakeTranscript.ForBundle(
                bundle.CipherSuite, bundle.ProtocolVersion, bundle.IdentityKey, bundle.PostQuantumIdentityKey,
                bundle.SignedPreKeyId, bundle.SignedPreKey, bundle.PostQuantumPreKeyId, bundle.PostQuantumPreKey,
                bundle.CreationTimestamp);
            bundle.PostQuantumSignature = PostQuantumPrimitives.Sign(PostQuantumAlgorithm.MlDsa87, attacker.PrivateKey, transcript);

            Assert.IsTrue(PostQuantumPrimitives.Verify(
                PostQuantumAlgorithm.MlDsa87, attacker.PublicKey, transcript, bundle.PostQuantumSignature),
                "Precondition: the attacker's ML-DSA signature is itself valid.");
            Assert.IsFalse(await _alice.ValidateKeyBundleAsync(bundle));
        }

        // ---------------------------------------------------------------
        // No downgrade: one endpoint, one suite
        // ---------------------------------------------------------------

        /// <summary>
        /// The downgrade attack: take a hybrid bundle, drop the post-quantum fields and
        /// relabel it classical. Neither a hybrid nor a classical endpoint may accept it,
        /// because the Ed25519 signature covers the hybrid transcript, not the bare prekey.
        /// </summary>
        [TestMethod]
        public async Task Bundle_HybridStrippedAndRelabelledClassical_IsRejectedByEveryEndpoint()
        {
            X3DHPublicBundle stripped = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            stripped.CipherSuite = CipherSuite.Classical;
            stripped.PostQuantumIdentityKey = null;
            stripped.PostQuantumPreKey = null;
            stripped.PostQuantumPreKeyId = 0;
            stripped.PostQuantumSignature = null;

            Assert.IsTrue(stripped.Validate(), "Precondition: the stripped bundle is structurally a valid classical bundle.");
            Assert.IsFalse(await _alice.ValidateKeyBundleAsync(stripped), "A hybrid endpoint refuses any classical bundle.");
            Assert.IsFalse(await _classical.ValidateKeyBundleAsync(stripped),
                "A classical endpoint must also refuse it: no signature over the bare prekey exists.");
        }

        [TestMethod]
        public async Task HybridEndpoint_RefusesAGenuineClassicalBundle()
        {
            X3DHPublicBundle classicalBundle = (await _classical.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            Assert.IsTrue(await _classical.ValidateKeyBundleAsync(classicalBundle), "Precondition: the bundle is valid.");
            Assert.IsFalse(await _alice.ValidateKeyBundleAsync(classicalBundle));
            await Assert.ThrowsExceptionAsync<ArgumentException>(
                () => _alice.InitiateSessionAsSenderAsync(classicalBundle, _aliceIdentity));
        }

        [TestMethod]
        public async Task ClassicalEndpoint_RefusesAHybridBundle()
        {
            X3DHPublicBundle hybridBundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            Assert.IsFalse(await _classical.ValidateKeyBundleAsync(hybridBundle));
        }

        [TestMethod]
        public async Task ClassicalBundleCarryingPostQuantumFields_IsRejected()
        {
            X3DHPublicBundle bundle = (await _classical.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            bundle.PostQuantumPreKey = PostQuantumPrimitives.GenerateKemKeyPair(PostQuantumAlgorithm.MlKem1024).PublicKey;
            bundle.PostQuantumPreKeyId = 7;

            // Fields that look like protection but are not signed or used must not be tolerated.
            Assert.IsFalse(await _classical.ValidateKeyBundleAsync(bundle));
        }

        [TestMethod]
        public async Task HybridReceiver_RefusesAClassicalHandshake()
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            var classicalHandshake = new InitialMessageData(
                _aliceIdentity.PublicKey, Sodium.GenerateX25519KeyPair().PublicKey, bobBundle.SignedPreKeyId, null);

            await Assert.ThrowsExceptionAsync<CryptographicException>(
                () => _bob.EstablishSessionAsReceiverAsync(classicalHandshake, bobBundle));
        }

        [TestMethod]
        public async Task ClassicalReceiver_RefusesAHybridHandshake()
        {
            X3DHKeyBundle classicalBundle = await _classical.CreateKeyBundleAsync(_bobIdentity, 3);

            // Everything a classical handshake needs is present and correct (in particular the
            // signed prekey ID matches), so the only thing wrong with this message is its suite.
            // Without the suite check the endpoint would complete it as a classical handshake.
            var hybridLabelled = new InitialMessageData(
                _aliceIdentity.PublicKey, Sodium.GenerateX25519KeyPair().PublicKey, classicalBundle.SignedPreKeyId, null)
            {
                CipherSuite = Hybrid,
                RecipientPostQuantumPreKeyId = 7,
                PostQuantumCiphertext = new byte[Constants.ML_KEM_1024_CIPHERTEXT_SIZE]
            };

            Assert.IsTrue(hybridLabelled.IsValid(), "Precondition: the message is structurally a valid hybrid handshake.");
            await Assert.ThrowsExceptionAsync<CryptographicException>(
                () => _classical.EstablishSessionAsReceiverAsync(hybridLabelled, classicalBundle));
        }

        /// <summary>
        /// A ratchet session cannot be continued under another suite: the two suites derive
        /// unrelated keys from the same inputs.
        /// </summary>
        [TestMethod]
        public void RatchetKeyDerivation_IsSeparatedBySuite()
        {
            byte[] secret = RandomNumberGenerator.GetBytes(32);
            byte[] dh = RandomNumberGenerator.GetBytes(32);

            var classicalInitial = RatchetKdf.DeriveInitialSessionKeys(CipherSuite.Classical, secret);
            var hybridInitial = RatchetKdf.DeriveInitialSessionKeys(Hybrid, secret);
            var hybridInitialAgain = RatchetKdf.DeriveInitialSessionKeys(Hybrid, secret);

            CollectionAssert.AreNotEqual(classicalInitial.RootKey, hybridInitial.RootKey);
            CollectionAssert.AreNotEqual(classicalInitial.ChainKey, hybridInitial.ChainKey);
            CollectionAssert.AreEqual(hybridInitial.RootKey, hybridInitialAgain.RootKey, "Derivation must be deterministic.");
            CollectionAssert.AreNotEqual(hybridInitial.RootKey, hybridInitial.ChainKey);

            CollectionAssert.AreNotEqual(
                RatchetKdf.DeriveRatchetKeys(CipherSuite.Classical, secret, dh).RootKey,
                RatchetKdf.DeriveRatchetKeys(Hybrid, secret, dh).RootKey);
            CollectionAssert.AreNotEqual(
                RatchetKdf.DeriveMessageKey(CipherSuite.Classical, secret),
                RatchetKdf.DeriveMessageKey(Hybrid, secret));
            CollectionAssert.AreNotEqual(
                RatchetKdf.DeriveMessageKey(Hybrid, secret),
                RatchetKdf.AdvanceChainKey(Hybrid, secret),
                "The message key and the next chain key must be independent.");
        }

        // ---------------------------------------------------------------
        // Session key is bound to the whole handshake
        // ---------------------------------------------------------------

        [TestMethod]
        [DataRow(0, DisplayName = "sender identity key")]
        [DataRow(1, DisplayName = "recipient identity key")]
        [DataRow(2, DisplayName = "recipient ML-DSA identity key")]
        [DataRow(3, DisplayName = "signed prekey id")]
        [DataRow(4, DisplayName = "signed prekey")]
        [DataRow(5, DisplayName = "one-time prekey id")]
        [DataRow(6, DisplayName = "one-time prekey")]
        [DataRow(7, DisplayName = "ML-KEM prekey id")]
        [DataRow(8, DisplayName = "ML-KEM prekey")]
        [DataRow(9, DisplayName = "sender ephemeral key")]
        [DataRow(10, DisplayName = "ML-KEM ciphertext")]
        [DataRow(11, DisplayName = "cipher suite")]
        public void SessionKeyInfo_ChangesWhenAnyHandshakeValueChanges(int changedField)
        {
            byte[][] fields = Enumerable.Range(0, 7).Select(i => RandomNumberGenerator.GetBytes(32)).ToArray();
            byte[] ciphertext = RandomNumberGenerator.GetBytes(32);
            uint[] ids = { 11, 22, 33 };
            CipherSuite suite = Hybrid;

            byte[] Build() => HybridHandshakeTranscript.ForSessionKey(
                suite, fields[0], fields[1], fields[2], ids[0], fields[3], ids[1], fields[4], ids[2], fields[5], fields[6],
                ciphertext);

            byte[] original = Build();

            switch (changedField)
            {
                case 0: fields[0][0] ^= 1; break;
                case 1: fields[1][0] ^= 1; break;
                case 2: fields[2][0] ^= 1; break;
                case 3: ids[0]++; break;
                case 4: fields[3][0] ^= 1; break;
                case 5: ids[1]++; break;
                case 6: fields[4][0] ^= 1; break;
                case 7: ids[2]++; break;
                case 8: fields[5][0] ^= 1; break;
                case 9: fields[6][0] ^= 1; break;
                case 10: ciphertext[0] ^= 1; break;
                case 11: suite = CipherSuite.Classical; break;
            }

            CollectionAssert.AreNotEqual(original, Build());
        }

        /// <summary>
        /// Length-prefixing must stop bytes sliding from one field into the next.
        /// </summary>
        [TestMethod]
        public void SessionKeyInfo_FieldBoundariesAreUnambiguous()
        {
            byte[] a = { 1, 2, 3 };
            byte[] b = { 4, 5 };
            byte[] other = new byte[4];

            byte[] first = HybridHandshakeTranscript.ForSessionKey(
                Hybrid, a, b, other, 1, other, null, default, 2, other, other, other);
            byte[] second = HybridHandshakeTranscript.ForSessionKey(
                Hybrid, new byte[] { 1, 2 }, new byte[] { 3, 4, 5 }, other, 1, other, null, default, 2, other, other, other);

            CollectionAssert.AreNotEqual(first, second);
        }

        // ---------------------------------------------------------------
        // Endpoint construction
        // ---------------------------------------------------------------

        [TestMethod]
        public void HybridEndpoint_WithoutAnMlDsaIdentity_CannotBeConstructed()
        {
            var ex = Assert.ThrowsException<LibEmiddleException>(
                () => new X3DHProtocol(_cryptoProvider, new X3DHOptions { CipherSuite = Hybrid }));

            Assert.AreEqual(LibEmiddleErrorCode.InvalidKey, ex.ErrorCode);
        }

        [TestMethod]
        public void HybridEndpoint_WithMismatchedMlDsaKeyPair_CannotBeConstructed()
        {
            KeyPair one = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87);
            KeyPair two = PostQuantumPrimitives.GenerateSignatureKeyPair(PostQuantumAlgorithm.MlDsa87);

            var ex = Assert.ThrowsException<LibEmiddleException>(() => new X3DHProtocol(_cryptoProvider, new X3DHOptions
            {
                CipherSuite = Hybrid,
                PostQuantumIdentityKeyPair = new KeyPair(one.PublicKey, two.PrivateKey)
            }));

            Assert.AreEqual(LibEmiddleErrorCode.InvalidKey, ex.ErrorCode);
        }

        // ---------------------------------------------------------------
        // Wire format and identity
        // ---------------------------------------------------------------

        [TestMethod]
        public async Task Bundle_SurvivesJsonSerializationAndStillValidates()
        {
            X3DHPublicBundle bundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            X3DHPublicBundle roundTripped = JsonSerialization.Deserialize<X3DHPublicBundle>(JsonSerialization.Serialize(bundle));

            Assert.AreEqual(Hybrid, roundTripped.CipherSuite);
            Assert.IsTrue(await _alice.ValidateKeyBundleAsync(roundTripped));
            Assert.IsTrue(await _alice.ValidateKeyBundleAsync(bundle.Clone()), "Clone must copy every suite field.");
        }

        [TestMethod]
        public async Task IdentityFingerprint_CoversTheMlDsaIdentityKey()
        {
            X3DHPublicBundle bundle = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            X3DHPublicBundle sameIdentityNewPreKeys = (await _bob.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            X3DHPublicBundle otherMlDsaIdentity =
                (await PostQuantumTestSupport.CreateHybridProtocol(_cryptoProvider).CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();
            X3DHPublicBundle classical = (await _classical.CreateKeyBundleAsync(_bobIdentity, 3)).ToPublicBundle();

            byte[] fingerprint = bundle.ComputeIdentityFingerprint();

            Assert.AreEqual(64, fingerprint.Length);
            CollectionAssert.AreEqual(fingerprint, sameIdentityNewPreKeys.ComputeIdentityFingerprint(),
                "Rotating prekeys must not change the identity fingerprint.");
            CollectionAssert.AreNotEqual(fingerprint, otherMlDsaIdentity.ComputeIdentityFingerprint(),
                "Same Ed25519 key but a different ML-DSA key is a different identity.");
            CollectionAssert.AreNotEqual(fingerprint, classical.ComputeIdentityFingerprint());
        }

        // ---------------------------------------------------------------
        // Helpers
        // ---------------------------------------------------------------

        private async Task<(DoubleRatchetSession Alice, DoubleRatchetSession Bob)> EstablishSessionsAsync()
        {
            var adapterAlice = new ProtocolAdapter(_alice, _doubleRatchet, _cryptoProvider);
            var adapterBob = new ProtocolAdapter(_bob, _doubleRatchet, _cryptoProvider);
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            string sessionId = Guid.NewGuid().ToString();

            var (aliceSession, initialMessage) = await adapterAlice.PrepareSenderSessionAsync(
                bobBundle.ToPublicBundle(), _aliceIdentity, sessionId);
            DoubleRatchetSession bobSession = await adapterBob.PrepareReceiverSessionAsync(initialMessage, bobBundle, sessionId);

            return (aliceSession, bobSession);
        }

        private (DoubleRatchetSession Sender, DoubleRatchetSession Receiver) ExchangeAndAssert(
            DoubleRatchetSession sender, DoubleRatchetSession receiver, string text)
        {
            var (updatedSender, encrypted) = _doubleRatchet.Encrypt(sender, text);
            var (updatedReceiver, decrypted) = _doubleRatchet.Decrypt(receiver, encrypted);

            Assert.AreEqual(text, decrypted);
            return (updatedSender, updatedReceiver);
        }

        private async Task<MailboxMessage> CreateHybridKeyExchangeMessageAsync(ProtocolAdapter adapter)
        {
            X3DHKeyBundle bobBundle = await _bob.CreateKeyBundleAsync(_bobIdentity, 3);
            SenderSessionResult alice = await _alice.InitiateSessionAsSenderAsync(bobBundle.ToPublicBundle(), _aliceIdentity);

            return adapter.CreateKeyExchangeMessage(alice.MessageDataToSend, _bobIdentity.PublicKey, _aliceIdentity.PublicKey);
        }
    }
}
