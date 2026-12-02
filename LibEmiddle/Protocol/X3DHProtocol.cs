using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto.PostQuantum;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;

namespace LibEmiddle.Protocol
{
    /// <summary>
    /// Provides an implementation of the Signal X3DH (Extended Triple Diffie-Hellman) protocol
    /// to establish secure session keys between parties.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The <see cref="CipherSuite.Classical"/> suite is X3DH as specified by Signal.
    /// </para>
    /// <para>
    /// The <see cref="CipherSuite.HybridMlKem1024MlDsa87"/> suite follows Signal's PQXDH
    /// design: the X25519 exchanges are kept and an ML-KEM-1024 shared secret is added to the
    /// key derivation input, so the session key stays secret unless both are broken. The
    /// prekeys are signed with Ed25519 and ML-DSA-87 over a transcript that also covers the
    /// suite and protocol version, and the session key is derived with HKDF-SHA-512 over the
    /// full handshake transcript.
    /// </para>
    /// <para>
    /// What the hybrid suite does not provide: the initiator is still authenticated only by
    /// X25519, so the responder has no post-quantum assurance of who started the session.
    /// </para>
    /// </remarks>
    public class X3DHProtocol : IX3DHProtocol
    {
        private const PostQuantumAlgorithm KemAlgorithm = PostQuantumAlgorithm.MlKem1024;
        private const PostQuantumAlgorithm SignatureAlgorithm = PostQuantumAlgorithm.MlDsa87;

        private readonly ICryptoProvider _cryptoProvider;
        private readonly CipherSuite _suite;
        private readonly int _minimumMajorVersion;
        private readonly int _minimumMinorVersion;
        private readonly byte[]? _postQuantumIdentityPublic;
        private readonly byte[]? _postQuantumIdentitySeed;

        /// <summary>
        /// Creates the protocol for one endpoint.
        /// </summary>
        /// <param name="cryptoProvider">The cryptographic provider.</param>
        /// <param name="options">
        /// The endpoint's handshake policy. When null the endpoint uses the classical suite
        /// and accepts every supported protocol version.
        /// </param>
        /// <exception cref="LibEmiddleException">
        /// If the policy cannot be honoured: an unknown suite, a hybrid suite on a platform
        /// without ML-KEM/ML-DSA or without a valid ML-DSA-87 identity key pair, or a minimum
        /// protocol version this library does not implement.
        /// </exception>
        public X3DHProtocol(ICryptoProvider cryptoProvider, X3DHOptions? options = null)
        {
            _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
            options ??= new X3DHOptions();

            // A minimum above our own version could never be met, even by an identical peer.
            if (!ProtocolVersion.TryParse(options.MinimumProtocolVersion, out _minimumMajorVersion, out _minimumMinorVersion) ||
                !ProtocolVersion.MeetsMinimum(
                    ProtocolVersion.MAJOR_VERSION, ProtocolVersion.MINOR_VERSION,
                    _minimumMajorVersion, _minimumMinorVersion))
            {
                throw new LibEmiddleException(
                    $"MinimumProtocolVersion '{options.MinimumProtocolVersion}' is not usable: it must be " +
                    $"'major.minor' and no newer than this library's protocol version {LocalProtocolVersion}.",
                    LibEmiddleErrorCode.UnsupportedConfiguration);
            }

            _suite = options.CipherSuite;
            switch (_suite)
            {
                case CipherSuite.Classical:
                    break;

                case CipherSuite.HybridMlKem1024MlDsa87:
                    PostQuantumPrimitives.EnsureSupported();

                    if (options.PostQuantumIdentityKeyPair is not { } identity ||
                        identity.PublicKey.Length != Constants.ML_DSA_87_PUBLIC_KEY_SIZE ||
                        identity.PrivateKey.Length != Constants.ML_DSA_87_PRIVATE_SEED_SIZE)
                    {
                        throw new LibEmiddleException(
                            "The hybrid cipher suite requires an ML-DSA-87 identity key pair " +
                            $"({Constants.ML_DSA_87_PUBLIC_KEY_SIZE}-byte public key, " +
                            $"{Constants.ML_DSA_87_PRIVATE_SEED_SIZE}-byte private seed).",
                            LibEmiddleErrorCode.InvalidKey);
                    }

                    // A mismatched pair would publish bundles nobody can verify; fail now instead.
                    byte[] derivedPublic = PostQuantumPrimitives.DeriveSignaturePublicKey(SignatureAlgorithm, identity.PrivateKey);
                    if (!CryptographicOperations.FixedTimeEquals(derivedPublic, identity.PublicKey))
                    {
                        throw new LibEmiddleException(
                            "The ML-DSA-87 identity public key does not belong to the supplied private seed.",
                            LibEmiddleErrorCode.InvalidKey);
                    }

                    _postQuantumIdentityPublic = identity.PublicKey.ToArray();
                    _postQuantumIdentitySeed = identity.PrivateKey.ToArray();
                    break;

                default:
                    throw new LibEmiddleException(
                        $"Cipher suite {_suite} is not implemented.",
                        LibEmiddleErrorCode.UnsupportedConfiguration);
            }
        }

        private static string LocalProtocolVersion => $"{ProtocolVersion.MAJOR_VERSION}.{ProtocolVersion.MINOR_VERSION}";

        /// <summary>
        /// Creates a new X3DH key bundle, generating necessary public and private keys,
        /// signing the Signed PreKey, and populating the bundle object securely.
        /// </summary>
        /// <param name="identityKeyPair">Optional existing Ed25519 identity key pair. If null, a new one is generated.</param>
        /// <param name="numOneTimeKeys">Number of one-time prekeys to generate.</param>
        /// <returns>A complete X3DHKeyBundle containing public and private keys.</returns>
        public async Task<X3DHKeyBundle> CreateKeyBundleAsync(KeyPair? identityKeyPair = null, int numOneTimeKeys = 5)
        {
            // Ensures bundle contains private keys for IK, SPK, and OPKs
            KeyPair localIdentityKeyPair;
            KeyPair signedPreKeyPair;
            var oneTimePreKeysPublic = new List<byte[]>(numOneTimeKeys);
            var oneTimePreKeyIds = new List<uint>(numOneTimeKeys);
            var oneTimePreKeysPrivateTemp = new Dictionary<uint, byte[]>(numOneTimeKeys);

            byte[]? signature = null;
            byte[]? postQuantumPreKeyPublic = null;
            byte[]? postQuantumPreKeySeed = null;
            byte[]? postQuantumSignature = null;
            uint postQuantumPreKeyId = 0;

            try
            {
                // --- 1. Identity Key ---
                localIdentityKeyPair = identityKeyPair ?? await _cryptoProvider.GenerateKeyPairAsync(KeyType.Ed25519);

                // Validate the identity key pair
                if (localIdentityKeyPair.PublicKey == null || localIdentityKeyPair.PrivateKey == null ||
                    localIdentityKeyPair.PublicKey.Length != Constants.ED25519_PUBLIC_KEY_SIZE ||
                    localIdentityKeyPair.PrivateKey.Length != Constants.ED25519_PRIVATE_KEY_SIZE)
                {
                    throw new ArgumentException("Invalid identity key pair format or size.");
                }

                // --- 2. Signed PreKey ---
                signedPreKeyPair = await _cryptoProvider.GenerateKeyPairAsync(KeyType.X25519);
                if (signedPreKeyPair.PublicKey == null || signedPreKeyPair.PrivateKey == null ||
                    signedPreKeyPair.PublicKey.Length != Constants.X25519_KEY_SIZE ||
                    signedPreKeyPair.PrivateKey.Length != Constants.X25519_KEY_SIZE)
                {
                    throw new CryptographicException("Generated signed pre-key pair has invalid size.");
                }

                // --- 3. Signed PreKey ID and bundle metadata (needed before signing: the hybrid suite signs them) ---
                uint signedPreKeyId = GenerateSecureRandomId(); // Generate non-zero ID
                string protocolVersion = LocalProtocolVersion;
                long creationTimestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

                // --- 4. Sign the prekeys ---
                if (_suite == CipherSuite.HybridMlKem1024MlDsa87)
                {
                    KeyPair postQuantumPreKeyPair = PostQuantumPrimitives.GenerateKemKeyPair(KemAlgorithm);
                    postQuantumPreKeyPublic = postQuantumPreKeyPair.PublicKey;
                    postQuantumPreKeySeed = postQuantumPreKeyPair.PrivateKey;
                    postQuantumPreKeyId = GenerateSecureRandomId();

                    byte[] transcript = HybridHandshakeTranscript.ForBundle(
                        _suite,
                        protocolVersion,
                        localIdentityKeyPair.PublicKey,
                        _postQuantumIdentityPublic,
                        signedPreKeyId,
                        signedPreKeyPair.PublicKey,
                        postQuantumPreKeyId,
                        postQuantumPreKeyPublic,
                        creationTimestamp);

                    signature = await _cryptoProvider.SignAsync(transcript, localIdentityKeyPair.PrivateKey);
                    postQuantumSignature = PostQuantumPrimitives.Sign(SignatureAlgorithm, _postQuantumIdentitySeed, transcript);
                }
                else
                {
                    signature = await _cryptoProvider.SignAsync(signedPreKeyPair.PublicKey, localIdentityKeyPair.PrivateKey);
                }

                if (signature == null || signature.Length != Constants.ED25519_SIGNATURE_SIZE)
                {
                    throw new CryptographicException("Failed to sign SPK or invalid signature size.");
                }

                // --- 5. One-Time PreKeys ---
                LoggingManager.LogDebug(nameof(X3DHProtocol), $"Generating {numOneTimeKeys} One-Time PreKeys...");
                int generatedCount = 0;
                for (int i = 0; i < numOneTimeKeys; i++)
                {
                    try
                    {
                        var opkPair = await _cryptoProvider.GenerateKeyPairAsync(KeyType.X25519);
                        if (opkPair.PublicKey == null || opkPair.PrivateKey == null ||
                            opkPair.PublicKey.Length != Constants.X25519_KEY_SIZE ||
                            opkPair.PrivateKey.Length != Constants.X25519_KEY_SIZE)
                        {
                            LoggingManager.LogWarning(nameof(X3DHProtocol), "Generated invalid OPK size, retrying...");
                            i--;
                            continue;
                        }

                        uint opkId = GenerateSecureRandomId();
                        // Store public key and ID
                        oneTimePreKeysPublic.Add(opkPair.PublicKey);
                        oneTimePreKeyIds.Add(opkId);
                        // Store private key temporarily
                        oneTimePreKeysPrivateTemp.Add(opkId, opkPair.PrivateKey);
                        generatedCount++;
                    }
                    catch (Exception ex)
                    {
                        LoggingManager.LogError(nameof(X3DHProtocol), $"Error generating OPK #{i + 1}: {ex.Message}");
                        if (generatedCount == 0 && i == numOneTimeKeys - 1)
                        {
                            throw new CryptographicException($"Failed all OPK generation attempts. Last error: {ex.Message}", ex);
                        }
                    }
                }

                if (generatedCount == 0)
                {
                    throw new CryptographicException("Failed to generate any valid OPKs.");
                }

                // --- 6. Create and Populate the Bundle ---
                var bundle = new X3DHKeyBundle
                {
                    // Public parts
                    IdentityKey = localIdentityKeyPair.PublicKey,
                    SignedPreKey = signedPreKeyPair.PublicKey,
                    SignedPreKeySignature = signature,
                    OneTimePreKeys = oneTimePreKeysPublic,
                    SignedPreKeyId = signedPreKeyId,
                    OneTimePreKeyIds = oneTimePreKeyIds,
                    // Meta
                    ProtocolVersion = protocolVersion,
                    CreationTimestamp = creationTimestamp,
                    // Suite
                    CipherSuite = _suite,
                    PostQuantumIdentityKey = _postQuantumIdentityPublic?.ToArray(),
                    PostQuantumPreKey = postQuantumPreKeyPublic,
                    PostQuantumPreKeyId = postQuantumPreKeyId,
                    PostQuantumSignature = postQuantumSignature
                };

                // --- 7. Set Private Keys Securely into Bundle ---
                bundle.SetIdentityKeyPrivate(localIdentityKeyPair.PrivateKey);
                bundle.SetSignedPreKeyPrivate(signedPreKeyPair.PrivateKey);
                if (postQuantumPreKeySeed != null)
                {
                    bundle.SetPostQuantumPreKeyPrivate(postQuantumPreKeySeed);
                }
                // Add all private OPKs to the bundle
                foreach (var kvp in oneTimePreKeysPrivateTemp)
                {
                    bundle.SetOneTimePreKeyPrivate(kvp.Key, kvp.Value);
                }

                return bundle;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(X3DHProtocol), $"Failed during bundle creation: {ex.Message}");
                throw;
            }
            finally
            {
                // --- 8. Securely Clear Temporary Private Keys (the bundle holds its own copies) ---
                foreach (var kvp in oneTimePreKeysPrivateTemp)
                {
                    SecureMemory.SecureClear(kvp.Value);
                }
                oneTimePreKeysPrivateTemp.Clear();
                SecureMemory.SecureClear(postQuantumPreKeySeed);
            }
        }

        /// <summary>
        /// Validates a public X3DH key bundle for correctness and security properties,
        /// including that it belongs to this endpoint's cipher suite and meets its minimum
        /// protocol version.
        /// </summary>
        /// <param name="bundle">The public bundle to validate.</param>
        /// <returns>True if the bundle is valid, false otherwise.</returns>
        public Task<bool> ValidateKeyBundleAsync(X3DHPublicBundle bundle)
        {
            if (bundle == null) return Task.FromResult(false);

            try
            {
                // Policy first: this endpoint speaks exactly one suite. Refusing here, before any
                // key is used, is what prevents a session at a weaker suite than configured.
                if (bundle.CipherSuite != _suite)
                {
                    LoggingManager.LogSecurityEvent(nameof(X3DHProtocol),
                        $"Bundle rejected: its cipher suite ({bundle.CipherSuite}) is not the suite this endpoint requires ({_suite}).",
                        isAlert: true);
                    return Task.FromResult(false);
                }

                if (!MeetsMinimumVersion(bundle.ProtocolVersion))
                {
                    LoggingManager.LogSecurityEvent(nameof(X3DHProtocol),
                        $"Bundle rejected: protocol version '{bundle.ProtocolVersion}' is unsupported or below the required minimum {_minimumMajorVersion}.{_minimumMinorVersion}.",
                        isAlert: true);
                    return Task.FromResult(false);
                }

                // Check required fields & sizes, including the fields the suite requires or forbids
                if (!bundle.Validate())
                {
                    LoggingManager.LogWarning(nameof(X3DHProtocol), "Bundle missing required fields or invalid sizes/ID.");
                    return Task.FromResult(false);
                }

                // Validate Key formats
                if (!_cryptoProvider.ValidateEd25519PublicKey(bundle.IdentityKey))
                {
                    LoggingManager.LogWarning(nameof(X3DHProtocol), "Invalid Ed25519 Identity Key format/value.");
                    return Task.FromResult(false);
                }
                if (!_cryptoProvider.ValidateX25519PublicKey(bundle.SignedPreKey))
                {
                    LoggingManager.LogWarning(nameof(X3DHProtocol), "Invalid X25519 Signed PreKey format/value.");
                    return Task.FromResult(false);
                }

                // Validate One-Time PreKeys if present
                if (bundle.OneTimePreKeys != null && bundle.OneTimePreKeys.Count > 0)
                {
                    for (int i = 0; i < bundle.OneTimePreKeys.Count; ++i)
                    {
                        if (!_cryptoProvider.ValidateX25519PublicKey(bundle.OneTimePreKeys[i]))
                        {
                            LoggingManager.LogWarning(nameof(X3DHProtocol), $"Invalid OneTimePreKey at index {i}.");
                            return Task.FromResult(false);
                        }
                    }
                }

                // Verify the prekey signature(s)
                if (!VerifyBundleSignatures(bundle))
                {
                    LoggingManager.LogWarning(nameof(X3DHProtocol), "Bundle signature verification failed.");
                    return Task.FromResult(false);
                }

                // Check pre-key age
                if (bundle.CreationTimestamp > 0)
                {
                    long ageMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - bundle.CreationTimestamp;
                    if (ageMs < 0) // Timestamp from the future?
                    {
                        LoggingManager.LogWarning(nameof(X3DHProtocol), "Bundle timestamp appears to be from the future.");
                        return Task.FromResult(false);
                    }
                    if (ageMs > Constants.SIGNED_PREKEY_MAX_AGE_MS)
                    {
                        LoggingManager.LogWarning(nameof(X3DHProtocol), $"Bundle signed pre-key is too old ({ageMs / (24 * 60 * 60 * 1000)} days).");
                        return Task.FromResult(false);
                    }
                    if (ageMs > Constants.SIGNED_PREKEY_ROTATION_MS)
                    {
                        LoggingManager.LogWarning(nameof(X3DHProtocol), "Bundle signed pre-key is due for rotation.");
                        // Note: Still valid, just a warning for the user.
                    }
                }

                return Task.FromResult(true); // All checks passed
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(X3DHProtocol), $"Error validating bundle: {ex.Message}");
                return Task.FromResult(false);
            }
        }

        /// <summary>
        /// Initiates an X3DH session AS THE SENDER (Alice).
        /// Calculates the shared secret and prepares the initial message data for the receiver.
        /// </summary>
        /// <param name="recipientBundle">The recipient's public key bundle.</param>
        /// <param name="senderIdentityKeyPair">The sender's long-term identity key pair (Ed25519).</param>
        /// <returns>A SenderSessionResult containing the derived shared key (SK) and the initial message data.</returns>
        public async Task<SenderSessionResult> InitiateSessionAsSenderAsync(
            X3DHPublicBundle recipientBundle,
            KeyPair senderIdentityKeyPair)
        {
            ArgumentNullException.ThrowIfNull(recipientBundle, nameof(recipientBundle));

            if (senderIdentityKeyPair.PublicKey == null) throw new ArgumentNullException(nameof(senderIdentityKeyPair.PublicKey));
            if (senderIdentityKeyPair.PrivateKey == null) throw new ArgumentNullException(nameof(senderIdentityKeyPair.PrivateKey));

            // Validate recipient bundle (also enforces this endpoint's suite and minimum version)
            if (!await ValidateKeyBundleAsync(recipientBundle))
                throw new ArgumentException("Invalid or incomplete recipient bundle.", nameof(recipientBundle));

            // We know required keys exist from validation, but check again for safety
            if (recipientBundle.IdentityKey == null || recipientBundle.SignedPreKey == null)
                throw new ArgumentException("Validated bundle unexpectedly missing required keys.", nameof(recipientBundle));

            byte[]? senderIK_X25519_Private = null;
            byte[]? ephemeralPrivateKey = null;
            byte[]? ephemeralPublicKey = null;
            byte[]? recipientIK_X25519_Public = null;
            byte[]? dh1 = null, dh2 = null, dh3 = null, dh4 = null;
            byte[]? postQuantumSecret = null;
            byte[]? sk = null; // The final shared key output of X3DH KDF

            uint? usedOneTimePreKeyId = null;
            byte[]? selectedOneTimePreKey = null;

            try
            {
                // 1. Convert Keys
                senderIK_X25519_Private = _cryptoProvider.ConvertEd25519PrivateKeyToX25519(senderIdentityKeyPair.PrivateKey);
                recipientIK_X25519_Public = _cryptoProvider.ConvertEd25519PublicKeyToX25519(recipientBundle.IdentityKey);

                // 2. Generate Ephemeral Key Pair (EK)
                var ephemeralKeyPairGen = await _cryptoProvider.GenerateKeyPairAsync(KeyType.X25519);

                // Validate the generated pair
                if (ephemeralKeyPairGen.PrivateKey == null || ephemeralKeyPairGen.PublicKey == null ||
                    ephemeralKeyPairGen.PrivateKey.Length != Constants.X25519_KEY_SIZE ||
                    ephemeralKeyPairGen.PublicKey.Length != Constants.X25519_KEY_SIZE)
                {
                    throw new CryptographicException("Failed to generate a valid ephemeral key pair (null or invalid size).");
                }

                ephemeralPrivateKey = ephemeralKeyPairGen.PrivateKey;
                ephemeralPublicKey = ephemeralKeyPairGen.PublicKey;

                // 3. Select Recipient's One-Time PreKey (OPK) if available
                if (recipientBundle.OneTimePreKeys != null && recipientBundle.OneTimePreKeys.Count > 0)
                {
                    int count = recipientBundle.OneTimePreKeys.Count;
                    int startIndex = RandomNumberGenerator.GetInt32(0, count);
                    for (int i = 0; i < count; ++i)
                    {
                        int currentIndex = (startIndex + i) % count;
                        byte[]? candidateKey = recipientBundle.OneTimePreKeys[currentIndex];

                        if (candidateKey != null &&
                           _cryptoProvider.ValidateX25519PublicKey(candidateKey) &&
                           recipientBundle.OneTimePreKeyIds != null &&
                           recipientBundle.OneTimePreKeyIds.Count == count)
                        {
                            selectedOneTimePreKey = candidateKey;
                            usedOneTimePreKeyId = recipientBundle.OneTimePreKeyIds[currentIndex];
                            LoggingManager.LogDebug(nameof(X3DHProtocol), $"Selected valid OPK with ID {usedOneTimePreKeyId}.");
                            break;
                        }
                    }
                    if (selectedOneTimePreKey == null)
                    {
                        LoggingManager.LogWarning(nameof(X3DHProtocol), "No valid one-time pre-key found in recipient bundle, proceeding without OPK.");
                    }
                }

                // 4. Perform Diffie-Hellman Calculations
                dh1 = await PerformDHAsync(senderIK_X25519_Private, recipientBundle.SignedPreKey);
                dh2 = await PerformDHAsync(ephemeralPrivateKey, recipientIK_X25519_Public);
                dh3 = await PerformDHAsync(ephemeralPrivateKey, recipientBundle.SignedPreKey);
                if (selectedOneTimePreKey != null)
                {
                    dh4 = await PerformDHAsync(ephemeralPrivateKey, selectedOneTimePreKey);
                }

                // 5. Prepare the initial message and derive the Shared Key (SK)
                var messageData = new InitialMessageData(
                    senderIdentityKeyPair.PublicKey,  // Alice's public Ed25519 IK
                    ephemeralPublicKey,               // Alice's public X25519 EK
                    recipientBundle.SignedPreKeyId,
                    usedOneTimePreKeyId
                )
                {
                    CipherSuite = _suite
                };

                if (_suite == CipherSuite.HybridMlKem1024MlDsa87)
                {
                    // Bundle validation guaranteed these fields are present and well formed.
                    (byte[] ciphertext, postQuantumSecret) =
                        PostQuantumPrimitives.Encapsulate(KemAlgorithm, recipientBundle.PostQuantumPreKey);

                    messageData.RecipientPostQuantumPreKeyId = recipientBundle.PostQuantumPreKeyId;
                    messageData.PostQuantumCiphertext = ciphertext;

                    byte[] info = HybridHandshakeTranscript.ForSessionKey(
                        _suite,
                        senderIdentityKeyPair.PublicKey,
                        recipientBundle.IdentityKey,
                        recipientBundle.PostQuantumIdentityKey,
                        recipientBundle.SignedPreKeyId,
                        recipientBundle.SignedPreKey,
                        usedOneTimePreKeyId,
                        selectedOneTimePreKey,
                        recipientBundle.PostQuantumPreKeyId,
                        recipientBundle.PostQuantumPreKey,
                        ephemeralPublicKey,
                        ciphertext);

                    sk = await DeriveHybridSharedKeyAsync(dh1, dh2, dh3, dh4, postQuantumSecret, info);
                }
                else
                {
                    sk = await DeriveX3DHSharedKeyAsync(dh1, dh2, dh3, dh4);
                }

                // 6. Prepare Result
                var result = new SenderSessionResult
                {
                    SharedKey = sk,
                    MessageDataToSend = messageData
                };

                sk = null; // Set local reference to null so finally block doesn't clear the returned key

                return result;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(X3DHProtocol), $"X3DH Sender initiation failed: {ex.Message}");
                throw;
            }
            finally
            {
                // Clear all sensitive materials
                SecureMemory.SecureClear(senderIK_X25519_Private);
                SecureMemory.SecureClear(ephemeralPrivateKey);
                SecureMemory.SecureClear(dh1);
                SecureMemory.SecureClear(dh2);
                SecureMemory.SecureClear(dh3);
                SecureMemory.SecureClear(dh4);
                SecureMemory.SecureClear(postQuantumSecret);
                SecureMemory.SecureClear(sk);
            }
        }

        /// <summary>
        /// Establishes an X3DH session AS THE RECEIVER (Bob).
        /// Uses the initial message from the sender and the receiver's own key bundle to derive the shared secret.
        /// </summary>
        /// <param name="initialMessage">The initial message data received from the sender.</param>
        /// <param name="receiverBundle">The receiver's complete key bundle (including private keys).</param>
        /// <returns>The derived 32-byte shared secret (SK).</returns>
        public async Task<byte[]> EstablishSessionAsReceiverAsync(
            InitialMessageData initialMessage,
            X3DHKeyBundle receiverBundle)
        {
            ArgumentNullException.ThrowIfNull(initialMessage, nameof(initialMessage));
            ArgumentNullException.ThrowIfNull(receiverBundle, nameof(receiverBundle));

            if (!initialMessage.IsValid())
                throw new ArgumentException("Invalid initial message data.", nameof(initialMessage));

            byte[]? receiverIK_Ed_Private = null;
            byte[]? receiverIK_X25519_Private = null;
            byte[]? receiverSPK_X25519_Private = null;
            byte[]? receiverOPK_X25519_Private = null;
            byte[]? receiverPostQuantumSeed = null;
            byte[]? senderIK_X25519_Public = null;
            byte[]? dh1 = null, dh2 = null, dh3 = null, dh4 = null;
            byte[]? postQuantumSecret = null;
            byte[]? sk = null;

            try
            {
                // 0. Policy: the handshake and our own bundle must both be for this endpoint's suite.
                // Checked before any private key is touched, so a handshake at another suite can
                // never produce a session.
                if (initialMessage.CipherSuite != _suite || receiverBundle.CipherSuite != _suite)
                {
                    LoggingManager.LogSecurityEvent(nameof(X3DHProtocol),
                        $"Handshake rejected: message suite {initialMessage.CipherSuite} / bundle suite {receiverBundle.CipherSuite} do not match the required suite {_suite}.",
                        isAlert: true);
                    throw new CryptographicException("Key agreement failed");
                }

                // 1. Load Receiver's Private Keys & Verify SPK ID
                receiverIK_Ed_Private = receiverBundle.GetIdentityKeyPrivate();
                if (receiverIK_Ed_Private == null)
                    throw new InvalidOperationException("Receiver bundle missing identity private key.");

                // Check SPK ID match
                if (receiverBundle.SignedPreKeyId != initialMessage.RecipientSignedPreKeyId)
                {
                    LoggingManager.LogSecurityEvent(nameof(X3DHProtocol), "SPK ID mismatch", isAlert: true);
                    throw new CryptographicException("Key agreement failed");
                }

                receiverSPK_X25519_Private = receiverBundle.GetSignedPreKeyPrivate();
                if (receiverSPK_X25519_Private == null) {
                    throw new InvalidOperationException($"Receiver's Signed PreKey private part missing.");
                }

                // Get OPK private key if needed
                if (initialMessage.RecipientOneTimePreKeyId.HasValue)
                {
                    uint opkId = initialMessage.RecipientOneTimePreKeyId.Value;
                    receiverOPK_X25519_Private = receiverBundle.GetOneTimePreKeyPrivate(opkId);
                    if (receiverOPK_X25519_Private == null)
                        throw new KeyNotFoundException($"Receiver's one-time pre-key private part not found.");
                }

                // 2. Convert Keys
                receiverIK_X25519_Private = _cryptoProvider.ConvertEd25519PrivateKeyToX25519(receiverIK_Ed_Private);
                senderIK_X25519_Public = _cryptoProvider.ConvertEd25519PublicKeyToX25519(initialMessage.SenderIdentityKeyPublic);

                // Validate sender public keys
                if (!_cryptoProvider.ValidateX25519PublicKey(senderIK_X25519_Public) ||
                    !_cryptoProvider.ValidateX25519PublicKey(initialMessage.SenderEphemeralKeyPublic))
                    throw new ArgumentException("Invalid public key format received from sender.", nameof(initialMessage));

                // 3. Perform DH Calculations
                dh1 = await PerformDHAsync(receiverSPK_X25519_Private, senderIK_X25519_Public);
                dh2 = await PerformDHAsync(receiverIK_X25519_Private, initialMessage.SenderEphemeralKeyPublic);
                dh3 = await PerformDHAsync(receiverSPK_X25519_Private, initialMessage.SenderEphemeralKeyPublic);
                if (receiverOPK_X25519_Private != null)
                {
                    dh4 = await PerformDHAsync(receiverOPK_X25519_Private, initialMessage.SenderEphemeralKeyPublic);
                }

                // 4. Derive Shared Key (SK)
                if (_suite == CipherSuite.HybridMlKem1024MlDsa87)
                {
                    if (receiverBundle.PostQuantumPreKeyId != initialMessage.RecipientPostQuantumPreKeyId)
                    {
                        LoggingManager.LogSecurityEvent(nameof(X3DHProtocol), "ML-KEM prekey ID mismatch", isAlert: true);
                        throw new CryptographicException("Key agreement failed");
                    }

                    receiverPostQuantumSeed = receiverBundle.GetPostQuantumPreKeyPrivate();
                    if (receiverPostQuantumSeed == null || !receiverBundle.ValidatePublicComponents())
                        throw new InvalidOperationException("Receiver bundle is missing its ML-KEM prekey.");

                    // ML-KEM rejects implicitly: a tampered ciphertext still yields a secret, just a
                    // different one. The session keys derived below then differ from the sender's
                    // and the first message fails to decrypt.
                    postQuantumSecret = PostQuantumPrimitives.Decapsulate(
                        KemAlgorithm, receiverPostQuantumSeed, initialMessage.PostQuantumCiphertext);

                    byte[]? oneTimePreKeyPublic = initialMessage.RecipientOneTimePreKeyId is { } usedOpkId
                        ? FindOneTimePreKeyPublic(receiverBundle, usedOpkId)
                        : null;

                    byte[] info = HybridHandshakeTranscript.ForSessionKey(
                        _suite,
                        initialMessage.SenderIdentityKeyPublic,
                        receiverBundle.IdentityKey,
                        receiverBundle.PostQuantumIdentityKey,
                        receiverBundle.SignedPreKeyId,
                        receiverBundle.SignedPreKey,
                        initialMessage.RecipientOneTimePreKeyId,
                        oneTimePreKeyPublic,
                        receiverBundle.PostQuantumPreKeyId,
                        receiverBundle.PostQuantumPreKey,
                        initialMessage.SenderEphemeralKeyPublic,
                        initialMessage.PostQuantumCiphertext);

                    sk = await DeriveHybridSharedKeyAsync(dh1, dh2, dh3, dh4, postQuantumSecret, info);
                }
                else
                {
                    sk = await DeriveX3DHSharedKeyAsync(dh1, dh2, dh3, dh4);
                }

                return sk; // Return the derived shared secret
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(X3DHProtocol), $"X3DH Receiver establishment failed: {ex.Message}");
                throw;
            }
            finally
            {
                // Clear all sensitive materials except the returned sk
                SecureMemory.SecureClear(receiverIK_Ed_Private);
                SecureMemory.SecureClear(receiverIK_X25519_Private);
                SecureMemory.SecureClear(receiverSPK_X25519_Private);
                SecureMemory.SecureClear(receiverOPK_X25519_Private);
                SecureMemory.SecureClear(receiverPostQuantumSeed);
                SecureMemory.SecureClear(dh1);
                SecureMemory.SecureClear(dh2);
                SecureMemory.SecureClear(dh3);
                SecureMemory.SecureClear(dh4);
                SecureMemory.SecureClear(postQuantumSecret);
                // Note: sk is returned and ownership transferred to caller
            }
        }

        /// <summary>
        /// Verifies the prekey signature(s) a bundle's suite requires. Returns false, never
        /// throws, for anything that does not verify.
        /// </summary>
        private bool VerifyBundleSignatures(X3DHPublicBundle bundle)
        {
            if (bundle.CipherSuite == CipherSuite.Classical)
            {
                // Classical suite: Ed25519 over the bare signed prekey.
                return _cryptoProvider.VerifySignature(bundle.SignedPreKey, bundle.SignedPreKeySignature, bundle.IdentityKey);
            }

            if (!PostQuantumPrimitives.ValidateKemPublicKey(KemAlgorithm, bundle.PostQuantumPreKey))
            {
                LoggingManager.LogWarning(nameof(X3DHProtocol), "Invalid ML-KEM-1024 prekey format/value.");
                return false;
            }

            byte[] transcript = HybridHandshakeTranscript.ForBundle(
                bundle.CipherSuite,
                bundle.ProtocolVersion,
                bundle.IdentityKey,
                bundle.PostQuantumIdentityKey,
                bundle.SignedPreKeyId,
                bundle.SignedPreKey,
                bundle.PostQuantumPreKeyId,
                bundle.PostQuantumPreKey,
                bundle.CreationTimestamp);

            // Both must verify. Evaluate both unconditionally so the result does not reveal
            // which of the two failed.
            bool classicalValid = _cryptoProvider.VerifySignature(transcript, bundle.SignedPreKeySignature, bundle.IdentityKey);
            bool postQuantumValid = PostQuantumPrimitives.Verify(
                SignatureAlgorithm, bundle.PostQuantumIdentityKey, transcript, bundle.PostQuantumSignature);

            return classicalValid & postQuantumValid;
        }

        /// <summary>
        /// Checks a peer's advertised protocol version against the supported range and this
        /// endpoint's minimum.
        /// </summary>
        private bool MeetsMinimumVersion(string? version)
        {
            // Every bundle states its version. One that does not comes from a protocol 2 peer,
            // which could omit it and which this library cannot exchange messages with.
            return ProtocolVersion.TryParse(version, out int major, out int minor)
                && ProtocolVersion.MeetsMinimum(major, minor, _minimumMajorVersion, _minimumMinorVersion);
        }

        private static byte[]? FindOneTimePreKeyPublic(X3DHKeyBundle bundle, uint oneTimePreKeyId)
        {
            int index = bundle.OneTimePreKeyIds.IndexOf(oneTimePreKeyId);
            return index >= 0 && index < bundle.OneTimePreKeys.Count ? bundle.OneTimePreKeys[index] : null;
        }

        // Helper methods for DH operations and key derivation
        private async Task<byte[]> PerformDHAsync(byte[] privateKey, byte[] publicKey)
        {
            return await Task.Run(() => {
                return _cryptoProvider.ScalarMult(privateKey, publicKey);
            });
        }

        /// <summary>
        /// Builds the key derivation input F || DH1 || DH2 || DH3 [|| DH4] [|| KEM secret],
        /// where F is 32 0xFF bytes as the Signal specifications require for X25519.
        /// </summary>
        private static byte[] BuildInputKeyMaterial(byte[] dh1, byte[] dh2, byte[] dh3, byte[]? dh4, byte[]? postQuantumSecret)
        {
            int ikmLength = 32 + dh1.Length + dh2.Length + dh3.Length + (dh4?.Length ?? 0) + (postQuantumSecret?.Length ?? 0);
            byte[] ikm = new byte[ikmLength];

            // Fill with 0xFF prefix as per Signal Protocol specification
            ikm.AsSpan(0, 32).Fill(0xFF);

            int offset = 32;
            dh1.AsSpan().CopyTo(ikm.AsSpan(offset, dh1.Length)); offset += dh1.Length;
            dh2.AsSpan().CopyTo(ikm.AsSpan(offset, dh2.Length)); offset += dh2.Length;
            dh3.AsSpan().CopyTo(ikm.AsSpan(offset, dh3.Length)); offset += dh3.Length;
            if (dh4 != null)
            {
                dh4.AsSpan().CopyTo(ikm.AsSpan(offset, dh4.Length)); offset += dh4.Length;
            }
            if (postQuantumSecret != null)
            {
                postQuantumSecret.AsSpan().CopyTo(ikm.AsSpan(offset, postQuantumSecret.Length));
            }

            return ikm;
        }

        private async Task<byte[]> DeriveX3DHSharedKeyAsync(byte[] dh1, byte[] dh2, byte[] dh3, byte[]? dh4 = null)
        {
            byte[] ikm = BuildInputKeyMaterial(dh1, dh2, dh3, dh4, postQuantumSecret: null);

            try
            {
                // FIXED: Use Signal-compliant key derivation with proper info string
                return await Task.Run(() => {
                    return Sodium.HkdfDerive(
                        ikm,
                        salt: null,
                        info: "LibEmiddle-X3DH-v3"u8.ToArray(), // Updated to match our Signal v3 naming
                        32);
                });
            }
            finally
            {
                // Clear the combined key material
                SecureMemory.SecureClear(ikm);
            }
        }

        /// <summary>
        /// Derives the hybrid session key with HKDF-SHA-512 from the X25519 outputs and the
        /// ML-KEM-1024 secret together, bound to the handshake transcript through
        /// <paramref name="info"/>. The empty salt is HKDF's default of 64 zero bytes, as in PQXDH.
        /// </summary>
        private static async Task<byte[]> DeriveHybridSharedKeyAsync(
            byte[] dh1, byte[] dh2, byte[] dh3, byte[]? dh4, byte[] postQuantumSecret, byte[] info)
        {
            byte[] ikm = BuildInputKeyMaterial(dh1, dh2, dh3, dh4, postQuantumSecret);

            try
            {
                return await Task.Run(() => Sodium.HkdfSha512Derive(ikm, salt: default, info, Constants.ROOT_KEY_SIZE));
            }
            finally
            {
                SecureMemory.SecureClear(ikm);
            }
        }

        private static uint GenerateSecureRandomId()
        {
            uint id;
            do
            {
                id = BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4), 0);
            } while (id == 0); // Ensure non-zero
            return id;
        }
    }
}
