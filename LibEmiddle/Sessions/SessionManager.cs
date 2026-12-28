using System.Collections.Concurrent;
using LibEmiddle.Abstractions;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Messaging.Group;
using LibEmiddle.Protocol;
using LibEmiddle.Core;
using LibEmiddle.KeyManagement;

namespace LibEmiddle.Sessions
{
    /// <summary>
    /// Implements the ISessionManager interface, providing centralized management
    /// for both individual and group chat sessions.
    /// Updated to work with the consolidated GroupSession implementation.
    /// </summary>
    /// <remarks>
    /// Initializes a new instance of the SessionManager class.
    /// </remarks>
    /// <param name="cryptoProvider">The cryptographic provider.</param>
    /// <param name="x3dhProtocol">The X3DH protocol implementation.</param>
    /// <param name="doubleRatchetProtocol">The Double Ratchet protocol implementation.</param>
    /// <param name="identityKeyPair">The identity key pair for this device.</param>
    /// <param name="sessionStoragePath">Optional path for storing session data.</param>
    public class SessionManager(
        ICryptoProvider cryptoProvider,
        IX3DHProtocol x3dhProtocol,
        IDoubleRatchetProtocol doubleRatchetProtocol,
        KeyPair identityKeyPair,
        string? sessionStoragePath = null) : ISessionManager, IDisposable
    {
        private readonly ICryptoProvider _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        private readonly IX3DHProtocol _x3dhProtocol = x3dhProtocol ?? throw new ArgumentNullException(nameof(x3dhProtocol));
        private readonly IDoubleRatchetProtocol _doubleRatchetProtocol = doubleRatchetProtocol ?? throw new ArgumentNullException(nameof(doubleRatchetProtocol));
        private readonly KeyPair _identityKeyPair = identityKeyPair;

        private readonly SessionPersistenceManager _persistenceManager = new(cryptoProvider, sessionStoragePath);
        private readonly ProtocolAdapter _protocolAdapter = new(
                x3dhProtocol,
                doubleRatchetProtocol,
                cryptoProvider);

        /// <summary>
        /// Tracks consumed OPK IDs so that the same one-time prekey is never used twice.
        /// The storage path for the consumed-ID list is co-located with the session storage.
        /// </summary>
        internal readonly OPKManager _opkManager = new OPKManager(sessionStoragePath ?? StoragePaths.Keys);

        /// <summary>
        /// The caller's active local key bundle, held so that replenishment can reference
        /// the existing OPK count. Updated via <see cref="RegisterLocalKeyBundleAsync"/>.
        /// </summary>
        private X3DHKeyBundle? _localKeyBundle;
        private readonly SemaphoreSlim _localBundleLock = new(1, 1);

        /// <summary>
        /// Bundles this client no longer publishes but can still be asked to answer: a peer may
        /// have fetched one before it was replaced, and its key exchange message may still be
        /// on its way. Oldest first. Guarded by <see cref="_localBundleLock"/>; entries expire
        /// <see cref="Constants.RETIRED_PREKEY_RETENTION_MS"/> after their creation.
        /// </summary>
        private readonly List<X3DHKeyBundle> _retiredKeyBundles = [];

        /// <summary>
        /// The most retired bundles kept at once. Expiry normally keeps the number far below
        /// this; the cap bounds it for a caller that replaces its bundle in a loop.
        /// </summary>
        private const int MaxRetiredKeyBundles = 8;

        /// <summary>
        /// Serializes loading, creating and replacing the local key bundle, so that two callers
        /// asking for it at the same time cannot each create one.
        /// </summary>
        private readonly SemaphoreSlim _localBundleLoadLock = new(1, 1);

        /// <summary>Whether key storage has been read. Guarded by <see cref="_localBundleLoadLock"/>.</summary>
        private bool _localBundlesLoaded;

        /// <summary>
        /// Key storage ID of this identity's own key bundle. It is derived from the identity
        /// public key so that two identities never share stored prekeys.
        /// </summary>
        private readonly string _localBundleKeyId =
            $"libemiddle:prekeys:{Convert.ToHexString(identityKeyPair.PublicKey ?? [])}";

        private readonly ConcurrentDictionary<string, ISession> _activeSessions = new();

        /// <summary>
        /// Maps Base64(senderIdentityKey) → sessionId for O(1) incoming-message routing.
        /// Populated whenever a chat session is created or loaded.
        /// </summary>
        private readonly ConcurrentDictionary<string, string> _senderKeyIndex = new();

        /// <summary>
        /// In-memory cache of recipient public bundles keyed by Base64(identityKey).
        /// Each entry stores the bundle paired with its cache-insertion UTC timestamp.
        /// Entries older than <see cref="BundleCacheTtl"/> are considered stale.
        /// </summary>
        private readonly ConcurrentDictionary<string, (X3DHPublicBundle Bundle, DateTime CachedAt)> _bundleCache = new();

        /// <summary>
        /// How long a bundle is considered fresh in the in-memory cache before it must be
        /// re-fetched or re-loaded from disk.  Defaults to 72 hours.
        /// </summary>
        private static readonly TimeSpan BundleCacheTtl = TimeSpan.FromHours(72);

        private readonly SemaphoreSlim _operationLock = new(1, 1);
        private volatile bool _disposed;

        /// <inheritdoc/>
        public async Task<ISession> CreateSessionAsync(byte[] recipientKey, object? options = null)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(recipientKey, nameof(recipientKey));

            await _operationLock.WaitAsync();
            try
            {
                // Determine session type based on options
                if (options is GroupSessionOptions groupOptions)
                {
                    return await CreateGroupSessionAsync(groupOptions);
                }
                else
                {
                    return await CreateChatSessionAsync(recipientKey, options as ChatSessionOptions);
                }
            }
            finally
            {
                _operationLock.Release();
            }
        }

        /// <inheritdoc/>
        public async Task<ISession> GetSessionAsync(string sessionId)
        {
            ThrowIfDisposed();
            ArgumentException.ThrowIfNullOrEmpty(sessionId, nameof(sessionId));

            // Check in-memory cache first
            if (_activeSessions.TryGetValue(sessionId, out var session))
            {
                return session;
            }

            // Try to load from disk
            await _operationLock.WaitAsync();
            try
            {
                // Check again after acquiring lock (double-checked locking)
                if (_activeSessions.TryGetValue(sessionId, out session))
                {
                    return session;
                }

                // Determine session type from ID
                if (sessionId.StartsWith("group-"))
                {
                    var groupSession = await LoadGroupSessionAsync(sessionId);
                    if (groupSession != null)
                    {
                        _activeSessions[sessionId] = groupSession;
                        return groupSession;
                    }
                }
                else
                {
                    var chatSession = await LoadChatSessionAsync(sessionId);
                    if (chatSession != null)
                    {
                        _activeSessions[sessionId] = chatSession;
                        if (chatSession is Messaging.Chat.ChatSession cs)
                            IndexChatSession(cs);
                        return chatSession;
                    }
                }

                throw new KeyNotFoundException($"Session {sessionId} not found.");
            }
            finally
            {
                _operationLock.Release();
            }
        }

        /// <inheritdoc/>
        public async Task<bool> SaveSessionAsync(ISession session)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(session, nameof(session));

            // Cache in memory
            _activeSessions[session.SessionId] = session;

            // Update sender-key routing index for chat sessions
            if (session is Messaging.Chat.ChatSession cs)
                IndexChatSession(cs);

            // Persist to disk based on session type
            if (session is IChatSession chatSession)
            {
                return await _persistenceManager.SaveChatSessionAsync(chatSession);
            }
            else if (session is IGroupSession groupSession)
            {
                return await _persistenceManager.SaveGroupSessionAsync(groupSession);
            }

            return false;
        }

        /// <inheritdoc/>
        public async Task<bool> DeleteSessionAsync(string sessionId)
        {
            ThrowIfDisposed();
            ArgumentException.ThrowIfNullOrEmpty(sessionId, nameof(sessionId));

            // Remove from memory and update sender-key index
            if (_activeSessions.TryRemove(sessionId, out var removed) &&
                removed is Messaging.Chat.ChatSession removedChat)
            {
                UnindexChatSession(removedChat);
            }

            // Delete from disk
            return await _persistenceManager.DeleteSessionAsync(sessionId);
        }

        /// <inheritdoc/>
        public async Task<string?[]> ListSessionsAsync(CancellationToken ct = default)
        {
            ThrowIfDisposed();

            // Get from disk
            return await _persistenceManager.ListSessionsAsync(ct);
        }

        /// <inheritdoc/>
        public async Task<IChatSession> CreateDirectMessageSessionAsync(
            byte[] recipientIdentityKey,
            string recipientUserId)
        {
            ThrowIfDisposed();

            if (recipientUserId == null)
                throw new ArgumentNullException(nameof(recipientUserId));
            if (recipientIdentityKey == null)
                throw new ArgumentNullException(nameof(recipientIdentityKey));

            var options = new ChatSessionOptions
            {
                RemoteUserId = recipientUserId,
                AutoActivate = true
            };

            return (IChatSession)await CreateSessionAsync(recipientIdentityKey, options);
        }

        /// <summary>
        /// Creates a new chat session using X3DH and Double Ratchet protocols.
        /// </summary>
        /// <param name="recipientKey">The recipient's public key.</param>
        /// <param name="options">Optional chat session options.</param>
        /// <returns>The created chat session.</returns>
        private async Task<IChatSession> CreateChatSessionAsync(byte[] recipientKey, ChatSessionOptions? options = null)
        {
            // Use default options if none provided
            options ??= new ChatSessionOptions
            {
                RotationStrategy = KeyRotationStrategy.Standard,
                TrackMessageHistory = true,
                MaxTrackedMessages = 100,
                AutoActivate = true
            };

            try
            {
                LoggingManager.LogInformation("SessionManager", $"Creating new chat session with recipient key {Convert.ToBase64String(recipientKey).Substring(0, 8)}");

                // Get or generate recipient's key bundle
                X3DHPublicBundle recipientBundle;

                if (recipientKey.Length == Constants.ED25519_PUBLIC_KEY_SIZE)
                {
                    // This is an identity key, we need to fetch the full bundle
                    recipientBundle = await GetOrCreateRecipientBundleAsync(recipientKey);
                }
                else
                {
                    // This is already a bundle in serialized form, deserialize it
                    string bundleJson = System.Text.Encoding.UTF8.GetString(recipientKey);
                    recipientBundle = JsonSerialization.Deserialize<X3DHPublicBundle>(bundleJson)
                        ?? throw new ArgumentException("Invalid recipient bundle format", nameof(recipientKey));

                    // Cache the bundle so future calls with just the identity key can find it
                    if (recipientBundle.IdentityKey != null && recipientBundle.IdentityKey.Length > 0)
                    {
                        _ = _persistenceManager.SaveKeyBundleAsync(recipientBundle);
                    }
                }

                // Validate the bundle
                if (!await _x3dhProtocol.ValidateKeyBundleAsync(recipientBundle))
                {
                    throw new ArgumentException("Invalid recipient key bundle", nameof(recipientKey));
                }

                // Use the protocol adapter to prepare a session with both X3DH and Double Ratchet.
                // The session ID is derived from the handshake, so the recipient computes the
                // same one when it answers the key exchange message.
                var (drSession, initialMessageData) = await _protocolAdapter.PrepareSenderSessionAsync(
                    recipientBundle,
                    _identityKeyPair);
                string sessionId = drSession.SessionId;

                // Create the chat session
                var chatSession = new ChatSession(
                    drSession,
                    recipientBundle.IdentityKey!,
                    _identityKeyPair.PublicKey!,
                    _doubleRatchetProtocol)
                {
                    RotationStrategy = options.RotationStrategy
                };

                // Set the initial message data for handshake
                chatSession.SetInitialMessageData(initialMessageData);

                // Add metadata if provided
                if (options.Metadata != null)
                {
                    foreach (var kvp in options.Metadata)
                    {
                        chatSession.Metadata[kvp.Key] = kvp.Value;
                    }
                }

                // Add remote user ID if provided
                if (!string.IsNullOrEmpty(options.RemoteUserId))
                {
                    chatSession.Metadata["RemoteUserId"] = options.RemoteUserId;
                }

                // Auto-activate if requested
                if (options.AutoActivate)
                {
                    await chatSession.ActivateAsync();
                }

                // Cache the session and update sender-key routing index
                _activeSessions[chatSession.SessionId] = chatSession;
                IndexChatSession(chatSession);

                // Persist the session
                await _persistenceManager.SaveChatSessionAsync(chatSession);

                LoggingManager.LogInformation("SessionManager", $"Successfully created chat session {sessionId}");

                return chatSession;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", "Failed to create chat session", ex);
                throw;
            }
        }

        /// <summary>
        /// Answers a key exchange message with whichever of this client's own key bundles the
        /// handshake was made against: the one it publishes now, or one it has retired but
        /// still keeps for handshakes that were already on their way.
        /// </summary>
        /// <returns>
        /// The session, or null if the message is not a usable key exchange message, names
        /// prekeys this client does not hold, or was already answered.
        /// </returns>
        public async Task<IChatSession?> ProcessKeyExchangeMessageAsync(
            MailboxMessage mailboxMessage,
            ChatSessionOptions? options = null)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(mailboxMessage, nameof(mailboxMessage));

            InitialMessageData? initialMessageData = _protocolAdapter.ExtractInitialMessageData(mailboxMessage);
            if (initialMessageData == null)
            {
                LoggingManager.LogWarning("SessionManager", "Failed to extract X3DH initial message data");
                return null;
            }

            X3DHKeyBundle? bundle = await FindLocalKeyBundleAsync(initialMessageData.RecipientSignedPreKeyId).ConfigureAwait(false);
            if (bundle == null)
            {
                LoggingManager.LogWarning("SessionManager",
                    $"Received a key exchange message for signed prekey {initialMessageData.RecipientSignedPreKeyId}, which this " +
                    "client does not hold: it never published it, or retired it longer ago than retired prekeys are kept.");
                return null;
            }

            return await ProcessKeyExchangeMessageAsync(mailboxMessage, bundle, options).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async Task<IChatSession?> ProcessKeyExchangeMessageAsync(
            MailboxMessage mailboxMessage,
            X3DHKeyBundle recipientBundle,
            ChatSessionOptions? options = null)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(mailboxMessage, nameof(mailboxMessage));
            ArgumentNullException.ThrowIfNull(recipientBundle, nameof(recipientBundle));

            // Use default options if none provided
            options ??= new ChatSessionOptions
            {
                RotationStrategy = KeyRotationStrategy.Standard,
                TrackMessageHistory = true,
                MaxTrackedMessages = 100,
                AutoActivate = true
            };

            // One handshake at a time: two deliveries of the same key exchange message must not
            // both find that its session does not exist yet and both create it.
            await _operationLock.WaitAsync();
            try
            {
                LoggingManager.LogInformation("SessionManager", $"Processing key exchange message from {Convert.ToBase64String(mailboxMessage.SenderKey).Substring(0, 8)}");

                // Extract the X3DH initial message data
                InitialMessageData? initialMessageData = _protocolAdapter.ExtractInitialMessageData(mailboxMessage);
                if (initialMessageData == null)
                {
                    LoggingManager.LogWarning("SessionManager", "Failed to extract X3DH initial message data");
                    return null;
                }

                // The session ID is derived from the handshake, giving the one the sender uses.
                string sessionId = HandshakeSessionId.Derive(initialMessageData, _identityKeyPair.PublicKey!);

                // A key exchange message can be delivered more than once, by the transport or by
                // an attacker. Answering it again would put the session back in its initial
                // state and it could no longer read what the peer sends next.
                if (await FindChatSessionAsync(sessionId) != null)
                {
                    LoggingManager.LogSecurityEvent("SessionManager",
                        $"Ignored a repeated key exchange message: session {sessionId} already exists.");
                    return null;
                }

                // Atomically check-and-mark the OPK as consumed BEFORE any key agreement work.
                // TryConsume performs the Contains check and HashSet.Add inside a single lock
                // acquisition, so two concurrent X3DH arrivals with the same OPK ID cannot both
                // slip through the guard. Passing allKnownIds also triggers replenishment if
                // the available count drops below the threshold.
                if (initialMessageData.RecipientOneTimePreKeyId.HasValue)
                {
                    uint opkId = initialMessageData.RecipientOneTimePreKeyId.Value;
                    IReadOnlyList<uint> allIds = recipientBundle.OneTimePreKeyIds;

                    // Guard: if every known OPK in the bundle has been consumed, there are no
                    // fresh keys to use. Throw so the caller can distinguish exhaustion from a
                    // duplicate-OPK rejection.
                    int available = _opkManager.GetAvailableCount(allIds);
                    if (available == 0 && allIds.Count > 0)
                    {
                        throw new InvalidOperationException(
                            "OPK exhausted: all one-time prekeys in the local bundle have been consumed. " +
                            "Replenish the bundle before accepting new X3DH handshakes.");
                    }

                    if (!_opkManager.TryConsume(opkId, allIds))
                    {
                        LoggingManager.LogSecurityEvent("SessionManager",
                            $"Rejected key-exchange: OPK {opkId} has already been consumed.",
                            isAlert: true);
                        return null;
                    }

                    LoggingManager.LogDebug("SessionManager",
                        $"OPK {opkId} atomically consumed before key agreement.");
                }

                // Use the protocol adapter to prepare a receiver session
                DoubleRatchetSession drSession;
                try
                {
                    drSession = await _protocolAdapter.PrepareReceiverSessionAsync(
                        initialMessageData,
                        recipientBundle,
                        sessionId);
                }
                finally
                {
                    // The one-time prekey is spent whether or not the handshake succeeded. Its
                    // private key is destroyed, in memory and at rest, so that a later compromise
                    // of this client cannot recover the handshake it was used in.
                    if (initialMessageData.RecipientOneTimePreKeyId is uint usedOpkId &&
                        recipientBundle.RemoveOneTimePreKeyPrivate(usedOpkId))
                    {
                        await PersistLocalKeyBundlesAsync(recipientBundle);
                    }
                }

                // Create the chat session
                var chatSession = new ChatSession(
                    drSession,
                    initialMessageData.SenderIdentityKeyPublic,
                    _identityKeyPair.PublicKey!,
                    _doubleRatchetProtocol)
                {
                    RotationStrategy = options.RotationStrategy
                };

                // Add metadata if provided
                if (options.Metadata != null)
                {
                    foreach (var kvp in options.Metadata)
                    {
                        chatSession.Metadata[kvp.Key] = kvp.Value;
                    }
                }

                // Add remote user ID if provided
                if (!string.IsNullOrEmpty(options.RemoteUserId))
                {
                    chatSession.Metadata["RemoteUserId"] = options.RemoteUserId;
                }

                // Auto-activate if requested
                if (options.AutoActivate)
                {
                    await chatSession.ActivateAsync();
                }

                // Cache the session and update sender-key routing index
                _activeSessions[chatSession.SessionId] = chatSession;
                IndexChatSession(chatSession);

                // Persist the session
                await _persistenceManager.SaveChatSessionAsync(chatSession);

                LoggingManager.LogInformation("SessionManager", $"Successfully created chat session {sessionId} from key exchange");

                return chatSession;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", "Failed to process key exchange message", ex);
                return null;
            }
            finally
            {
                _operationLock.Release();
            }
        }

        /// <summary>
        /// Creates a new group session using the consolidated GroupSession implementation.
        /// </summary>
        /// <param name="options">The group session options.</param>
        /// <returns>The created group session.</returns>
        private async Task<IGroupSession> CreateGroupSessionAsync(GroupSessionOptions options)
        {
            ArgumentNullException.ThrowIfNull(options, nameof(options));
            ArgumentException.ThrowIfNullOrEmpty(options.GroupId, "GroupId cannot be null or empty");

            try
            {
                LoggingManager.LogInformation("SessionManager", $"Creating new group session for group {options.GroupId}");

                // Create the consolidated GroupSession directly
                var groupSession = new GroupSession(
                    options.GroupId,
                    options.GroupName,
                    _identityKeyPair,
                    options.RotationStrategy,
                    _identityKeyPair.PublicKey); // Creator is this device

                // Add the creator as the first member (owner/admin)
                await groupSession.AddMemberAsync(_identityKeyPair.PublicKey);

                // Activate the session
                await groupSession.ActivateAsync();

                // Cache the session
                _activeSessions[groupSession.SessionId] = groupSession;

                // Persist the session
                await _persistenceManager.SaveGroupSessionAsync(groupSession);

                LoggingManager.LogInformation("SessionManager", $"Successfully created group session {groupSession.SessionId}");

                return groupSession;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", "Failed to create group session", ex);
                throw;
            }
        }

        /// <summary>
        /// Loads a chat session from persistent storage.
        /// </summary>
        /// <param name="sessionId">The ID of the session to load.</param>
        /// <returns>The loaded chat session, or null if not found.</returns>
        private async Task<IChatSession?> LoadChatSessionAsync(string sessionId)
        {
            try
            {
                return await _persistenceManager.LoadChatSessionAsync(sessionId, _doubleRatchetProtocol);
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", $"Failed to load chat session {sessionId}", ex);
                return null;
            }
        }

        /// <summary>
        /// Finds a chat session by ID among the active sessions and then in persistent storage.
        /// </summary>
        /// <returns>The session, or null if there is none with this ID.</returns>
        private async Task<IChatSession?> FindChatSessionAsync(string sessionId)
        {
            if (_activeSessions.TryGetValue(sessionId, out var active))
                return active as IChatSession;

            IChatSession? stored = await LoadChatSessionAsync(sessionId);
            if (stored is ChatSession chatSession)
            {
                _activeSessions[sessionId] = chatSession;
                IndexChatSession(chatSession);
            }

            return stored;
        }

        /// <summary>
        /// Loads a group session from persistent storage using the new consolidated GroupSession.
        /// </summary>
        /// <param name="sessionId">The ID of the session to load.</param>
        /// <returns>The loaded group session, or null if not found.</returns>
        private async Task<IGroupSession?> LoadGroupSessionAsync(string sessionId)
        {
            try
            {
                // Extract the group ID from the session ID (format: "group-{groupId}-{guid}")
                // The group name is not stored in the session ID — it is restored from serialized state.
                var parts = sessionId.Split('-');
                if (parts.Length < 2 || string.IsNullOrEmpty(parts[1]))
                {
                    LoggingManager.LogError("SessionManager", $"Invalid group session ID format: {sessionId}");
                    return null;
                }

                string groupId = parts[1];

                // Create a new GroupSession instance with an empty group name placeholder;
                // the real name will be restored by RestoreSerializedStateAsync below.
                var groupSession = new GroupSession(
                    groupId,
                    string.Empty,
                    _identityKeyPair,
                    KeyRotationStrategy.Standard); // Default strategy, will be restored from state

                // Load and restore the serialized state
                var serializedState = await _persistenceManager.LoadGroupSessionStateAsync(sessionId);
                if (!string.IsNullOrEmpty(serializedState))
                {
                    bool restored = await groupSession.RestoreSerializedStateAsync(serializedState);
                    if (restored)
                    {
                        LoggingManager.LogInformation("SessionManager", $"Successfully loaded group session {sessionId}");
                        return groupSession;
                    }
                }

                LoggingManager.LogWarning("SessionManager", $"Failed to restore group session state for {sessionId}");
                return null;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", $"Failed to load group session {sessionId}", ex);
                return null;
            }
        }

        /// <summary>
        /// Returns an existing active <see cref="IChatSession"/> with <paramref name="recipientPublicKey"/>,
        /// or creates a new one if none exists. Avoids opening duplicate sessions to the same peer.
        /// </summary>
        public async Task<IChatSession> GetOrCreateChatSessionAsync(
            byte[] recipientPublicKey,
            string? recipientUserId = null)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(recipientPublicKey, nameof(recipientPublicKey));

            // Fast path: check the in-memory session cache
            foreach (var kv in _activeSessions)
            {
                // A session that cannot send has only a handshake behind it, which anyone can
                // make in a peer's name, so it does not count as a session with that peer.
                if (kv.Value is Messaging.Chat.ChatSession { CanSend: true } cs &&
                    SecureMemory.SecureCompare(cs.RemotePublicKey, recipientPublicKey))
                {
                    return cs;
                }
            }

            // No cached session — create one
            var options = string.IsNullOrEmpty(recipientUserId)
                ? null
                : new ChatSessionOptions { RemoteUserId = recipientUserId };

            var session = await CreateSessionAsync(recipientPublicKey, options);
            if (session is IChatSession chatSession)
                return chatSession;

            throw new InvalidOperationException("Failed to create a chat session for the given recipient key.");
        }

        /// <summary>
        /// Creates and validates a local X3DH key bundle for receiving messages.
        /// </summary>
        /// <param name="numOneTimeKeys">Number of one-time prekeys to generate.</param>
        /// <returns>A complete X3DH key bundle.</returns>
        /// <remarks>
        /// The new bundle becomes the one this client publishes, in memory and in key storage.
        /// The bundle it replaces is retired rather than discarded: a peer may already have
        /// fetched it, so key exchange messages made against it are still answered until
        /// <see cref="Constants.RETIRED_PREKEY_RETENTION_MS"/> after it was created.
        /// </remarks>
        public async Task<X3DHKeyBundle> CreateLocalKeyBundleAsync(int numOneTimeKeys = 10)
        {
            ThrowIfDisposed();

            await _localBundleLoadLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await LoadStoredLocalKeyBundlesAsync().ConfigureAwait(false);
                return await CreateAndRegisterLocalKeyBundleAsync(numOneTimeKeys).ConfigureAwait(false);
            }
            finally
            {
                _localBundleLoadLock.Release();
            }
        }

        /// <summary>
        /// Returns the key bundle this client currently publishes: the one in memory, or else
        /// the one in key storage from an earlier run.
        /// </summary>
        /// <returns>The bundle, or null if this identity has none it could publish.</returns>
        public async Task<X3DHKeyBundle?> GetLocalKeyBundleAsync()
        {
            ThrowIfDisposed();

            await _localBundleLoadLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await LoadStoredLocalKeyBundlesAsync().ConfigureAwait(false);
                return await ReadCurrentLocalKeyBundleAsync().ConfigureAwait(false);
            }
            finally
            {
                _localBundleLoadLock.Release();
            }
        }

        /// <summary>
        /// Returns the public part of the key bundle this client publishes, creating one if the
        /// identity has none. Every call returns the same prekeys until the bundle is due for
        /// rotation (<see cref="Constants.SIGNED_PREKEY_ROTATION_MS"/>), when a new bundle takes
        /// its place and the old one is retired. One-time prekeys that have been used are left out.
        /// </summary>
        /// <param name="numOneTimeKeys">Number of one-time prekeys to generate if a bundle has to be created.</param>
        public async Task<X3DHPublicBundle> GetLocalPublicKeyBundleAsync(int numOneTimeKeys = 10)
        {
            ThrowIfDisposed();

            X3DHKeyBundle? bundle;
            await _localBundleLoadLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await LoadStoredLocalKeyBundlesAsync().ConfigureAwait(false);
                bundle = await ReadCurrentLocalKeyBundleAsync().ConfigureAwait(false);

                // Peers refuse a bundle older than SIGNED_PREKEY_MAX_AGE_MS, so it is replaced
                // before it gets there. Handshakes made against it are still answered.
                if (bundle == null || IsDueForRotation(bundle))
                    bundle = await CreateAndRegisterLocalKeyBundleAsync(numOneTimeKeys).ConfigureAwait(false);
            }
            finally
            {
                _localBundleLoadLock.Release();
            }

            X3DHPublicBundle publicBundle;
            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                publicBundle = bundle.ToPublicBundle();
            }
            finally
            {
                _localBundleLock.Release();
            }

            // A one-time prekey is refused the second time it is used, so it is not offered again.
            for (int i = publicBundle.OneTimePreKeyIds.Count - 1; i >= 0; i--)
            {
                if (_opkManager.IsConsumed(publicBundle.OneTimePreKeyIds[i]))
                {
                    publicBundle.OneTimePreKeyIds.RemoveAt(i);
                    publicBundle.OneTimePreKeys.RemoveAt(i);
                }
            }

            return publicBundle;
        }

        private static bool IsDueForRotation(X3DHKeyBundle bundle) =>
            bundle.CreationTimestamp > 0 &&
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - bundle.CreationTimestamp > Constants.SIGNED_PREKEY_ROTATION_MS;

        /// <summary>Caller must hold <see cref="_localBundleLoadLock"/>.</summary>
        private async Task<X3DHKeyBundle> CreateAndRegisterLocalKeyBundleAsync(int numOneTimeKeys)
        {
            try
            {
                LoggingManager.LogInformation("SessionManager", $"Creating local X3DH key bundle with {numOneTimeKeys} one-time keys");
                var bundle = await _x3dhProtocol.CreateKeyBundleAsync(_identityKeyPair, numOneTimeKeys).ConfigureAwait(false);
                // Register the new bundle so OPK tracking has a reference to the current OPK list.
                await ReplaceLocalKeyBundleAsync(bundle).ConfigureAwait(false);
                return bundle;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", "Failed to create local key bundle", ex);
                throw;
            }
        }

        private async Task<X3DHKeyBundle?> ReadCurrentLocalKeyBundleAsync()
        {
            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                return _localKeyBundle;
            }
            finally
            {
                _localBundleLock.Release();
            }
        }

        /// <summary>
        /// Finds the one of this client's own bundles that a handshake naming
        /// <paramref name="signedPreKeyId"/> was made against.
        /// </summary>
        private async Task<X3DHKeyBundle?> FindLocalKeyBundleAsync(uint signedPreKeyId)
        {
            // Reads key storage if this is the first use since the client started.
            X3DHKeyBundle? current = await GetLocalKeyBundleAsync().ConfigureAwait(false);
            if (current?.SignedPreKeyId == signedPreKeyId)
                return current;

            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                PruneRetiredKeyBundles();
                return _retiredKeyBundles.FindLast(bundle => bundle.SignedPreKeyId == signedPreKeyId);
            }
            finally
            {
                _localBundleLock.Release();
            }
        }

        /// <summary>
        /// Reads this identity's key bundles from key storage, once. Caller must hold
        /// <see cref="_localBundleLoadLock"/>.
        /// </summary>
        private async Task LoadStoredLocalKeyBundlesAsync()
        {
            if (_localBundlesLoaded)
                return;

            byte[]? data = await _cryptoProvider.RetrieveKeyAsync(_localBundleKeyId).ConfigureAwait(false);
            _localBundlesLoaded = true;
            if (data == null)
                return;

            try
            {
                var stored = LocalKeyBundleSerializer.Deserialize(data, _identityKeyPair.PrivateKey!);
                if (stored == null)
                {
                    LoggingManager.LogWarning("SessionManager",
                        "The stored local key bundles could not be read. A new bundle will be created.");
                    return;
                }

                X3DHKeyBundle? current = stored.Value.Current;
                if (current != null && !BelongsToThisIdentity(current))
                    current = null;

                // Validating with this client's own protocol instance tells whether the bundle
                // may still be published. It may not if it is too old, or was made for another
                // cipher suite or a protocol version this client no longer speaks (the key
                // exchange mode was changed, or the library upgraded).
                bool publishable = current != null &&
                    await _x3dhProtocol.ValidateKeyBundleAsync(current.ToPublicBundle()).ConfigureAwait(false);

                await _localBundleLock.WaitAsync().ConfigureAwait(false);
                try
                {
                    _retiredKeyBundles.AddRange(stored.Value.Retired.Where(BelongsToThisIdentity));

                    if (publishable && _localKeyBundle == null)
                    {
                        _localKeyBundle = current;
                    }
                    else if (current != null)
                    {
                        // No longer published, but a handshake made against it while it was
                        // may still arrive.
                        _retiredKeyBundles.Add(current);
                    }

                    PruneRetiredKeyBundles();
                }
                finally
                {
                    _localBundleLock.Release();
                }

                if (publishable)
                {
                    ConfigureReplenishment();
                    LoggingManager.LogInformation("SessionManager", "Loaded the stored local key bundle");
                }
                else if (current != null)
                {
                    LoggingManager.LogWarning("SessionManager",
                        "The stored local key bundle can no longer be published (it is too old, or was made for a " +
                        "different cipher suite or protocol version). A new bundle will be created.");
                }
            }
            finally
            {
                SecureMemory.SecureClear(data);
            }
        }

        private bool BelongsToThisIdentity(X3DHKeyBundle bundle) =>
            SecureMemory.SecureCompare(bundle.IdentityKey, _identityKeyPair.PublicKey!);

        /// <summary>
        /// Registers the current local X3DH key bundle with the OPK manager so that
        /// consumed-OPK tracking can determine the available count and trigger replenishment.
        /// Call this whenever the local bundle changes (e.g., after replenishment).
        /// </summary>
        /// <param name="bundle">The active local key bundle.</param>
        /// <remarks>
        /// The bundle becomes the one this client publishes and is written to key storage, so
        /// that its prekeys can still be answered after a restart. A different bundle that was
        /// registered before is retired, as described on <see cref="CreateLocalKeyBundleAsync"/>.
        /// </remarks>
        public async Task RegisterLocalKeyBundleAsync(X3DHKeyBundle bundle)
        {
            ArgumentNullException.ThrowIfNull(bundle);

            await _localBundleLoadLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await LoadStoredLocalKeyBundlesAsync().ConfigureAwait(false);
                await ReplaceLocalKeyBundleAsync(bundle).ConfigureAwait(false);
            }
            finally
            {
                _localBundleLoadLock.Release();
            }
        }

        /// <summary>
        /// Makes <paramref name="bundle"/> the published bundle and retires the one it
        /// replaces. Caller must hold <see cref="_localBundleLoadLock"/>.
        /// </summary>
        private async Task ReplaceLocalKeyBundleAsync(X3DHKeyBundle bundle)
        {
            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_localKeyBundle != null && !ReferenceEquals(_localKeyBundle, bundle))
                    _retiredKeyBundles.Add(_localKeyBundle);

                _retiredKeyBundles.Remove(bundle);
                _localKeyBundle = bundle;
                PruneRetiredKeyBundles();
            }
            finally
            {
                _localBundleLock.Release();
            }

            ConfigureReplenishment();
            await PersistLocalKeyBundlesAsync(bundle).ConfigureAwait(false);
        }

        private void ConfigureReplenishment()
        {
            _opkManager.SetReplenishmentCallback(async count =>
            {
                await ReplenishOPKsAsync(count).ConfigureAwait(false);
            });
        }

        /// <summary>
        /// Drops retired bundles that can no longer be legitimately asked for, destroying their
        /// private keys. Caller must hold <see cref="_localBundleLock"/>.
        /// </summary>
        private void PruneRetiredKeyBundles()
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            for (int i = _retiredKeyBundles.Count - 1; i >= 0; i--)
            {
                // A bundle without a creation time has an unknown age, so it is not kept.
                X3DHKeyBundle retired = _retiredKeyBundles[i];
                if (retired.CreationTimestamp <= 0 ||
                    now - retired.CreationTimestamp > Constants.RETIRED_PREKEY_RETENTION_MS)
                {
                    retired.ClearPrivateKeys();
                    _retiredKeyBundles.RemoveAt(i);
                }
            }

            while (_retiredKeyBundles.Count > MaxRetiredKeyBundles)
            {
                _retiredKeyBundles[0].ClearPrivateKeys();
                _retiredKeyBundles.RemoveAt(0);
            }
        }

        /// <summary>
        /// Writes this client's key bundles to key storage, if <paramref name="changed"/> is one
        /// of them. Called whenever a bundle is replaced or its private prekeys change.
        /// </summary>
        /// <remarks>
        /// The lock is held across the write so that concurrent changes are stored in order and
        /// the newest state is what remains on disk.
        /// </remarks>
        private async Task PersistLocalKeyBundlesAsync(X3DHKeyBundle changed)
        {
            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                // A bundle the caller supplied and never registered is not this manager's to store.
                if (!ReferenceEquals(changed, _localKeyBundle) && !_retiredKeyBundles.Contains(changed))
                    return;

                PruneRetiredKeyBundles();
                byte[] data = LocalKeyBundleSerializer.Serialize(_localKeyBundle, _retiredKeyBundles);
                try
                {
                    if (!await _cryptoProvider.StoreKeyAsync(_localBundleKeyId, data).ConfigureAwait(false))
                    {
                        LoggingManager.LogError("SessionManager",
                            "The local key bundles could not be written to key storage. The prekeys this client " +
                            "publishes will stop being answerable when it restarts.");
                    }
                }
                finally
                {
                    SecureMemory.SecureClear(data);
                }
            }
            finally
            {
                _localBundleLock.Release();
            }
        }

        /// <summary>
        /// Returns the OPK IDs from the current local bundle that have not yet been consumed,
        /// i.e., the IDs that are safe to publish in the public bundle.
        /// </summary>
        public IReadOnlyList<uint> GetAvailableOPKIds()
        {
            X3DHKeyBundle? bundle;
            _localBundleLock.Wait();
            try
            {
                bundle = _localKeyBundle;
            }
            finally
            {
                _localBundleLock.Release();
            }

            if (bundle == null)
                return Array.Empty<uint>();

            return _opkManager.FilterAvailable(bundle.OneTimePreKeyIds);
        }

        /// <summary>
        /// Generates <paramref name="count"/> new X25519 OPKs and appends them to the
        /// current local key bundle, then logs the updated available count.
        /// </summary>
        private async Task ReplenishOPKsAsync(int count)
        {
            X3DHKeyBundle? bundle;
            await _localBundleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                bundle = _localKeyBundle;
            }
            finally
            {
                _localBundleLock.Release();
            }

            if (bundle == null)
            {
                LoggingManager.LogWarning("SessionManager", "Cannot replenish OPKs: no local key bundle registered.");
                return;
            }

            try
            {
                // Generate a temporary bundle that contains only the new OPKs.
                var tempBundle = await _x3dhProtocol.CreateKeyBundleAsync(_identityKeyPair, count);

                // Copy the new OPKs (public + private) into the existing bundle.
                await _localBundleLock.WaitAsync().ConfigureAwait(false);
                try
                {
                    for (int i = 0; i < tempBundle.OneTimePreKeyIds.Count; i++)
                    {
                        uint newId = tempBundle.OneTimePreKeyIds[i];
                        byte[] newPublicKey = tempBundle.OneTimePreKeys[i];
                        byte[]? newPrivateKey = tempBundle.GetOneTimePreKeyPrivate(newId);

                        // Add the public key to the bundle's public list.
                        bundle.OneTimePreKeys.Add(newPublicKey);
                        bundle.OneTimePreKeyIds.Add(newId);

                        // Add the private key — requires the ID already in the public list.
                        if (newPrivateKey != null)
                        {
                            bundle.SetOneTimePreKeyPrivate(newId, newPrivateKey);
                        }
                    }
                }
                finally
                {
                    _localBundleLock.Release();
                }

                await PersistLocalKeyBundlesAsync(bundle).ConfigureAwait(false);

                int available = _opkManager.GetAvailableCount(bundle.OneTimePreKeyIds);
                LoggingManager.LogInformation("SessionManager",
                    $"OPK replenishment complete: added {tempBundle.OneTimePreKeyIds.Count} new OPKs. Available: {available}");
            }
            catch (Exception ex)
            {
                LoggingManager.LogError("SessionManager", $"Failed to replenish OPKs: {ex.Message}");
            }
        }

        /// <summary>
        /// Retrieves a recipient's key bundle by their identity key.
        /// Checks the in-memory TTL cache first, then falls back to disk persistence.
        /// </summary>
        /// <param name="recipientKey">The recipient's Ed25519 identity public key (32 bytes).</param>
        /// <returns>The cached <see cref="X3DHPublicBundle"/> for this identity key.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when no cached bundle is found for the given identity key.
        /// Obtain the recipient's full X3DHPublicBundle (IdentityKey + SignedPreKey + signature)
        /// and pass it as UTF-8 JSON bytes to <see cref="CreateSessionAsync"/> first,
        /// or call <c>FetchRecipientKeyBundleAsync</c> on the client when the transport supports it.
        /// </exception>
        private async Task<X3DHPublicBundle> GetOrCreateRecipientBundleAsync(byte[] recipientKey)
        {
            // 1. Check in-memory bundle cache (with TTL enforcement)
            string cacheKey = Convert.ToBase64String(recipientKey);
            if (_bundleCache.TryGetValue(cacheKey, out var cached))
            {
                if (DateTime.UtcNow - cached.CachedAt < BundleCacheTtl)
                {
                    LoggingManager.LogDebug("SessionManager",
                        $"Bundle cache hit for identity key {cacheKey[..Math.Min(8, cacheKey.Length)]}");
                    return cached.Bundle;
                }

                // Entry is stale — remove it so it gets re-loaded below
                _bundleCache.TryRemove(cacheKey, out _);
            }

            // 2. Fall back to disk persistence
            var bundle = await _persistenceManager.LoadKeyBundleByIdentityKeyAsync(recipientKey);
            if (bundle != null)
            {
                // Warm the in-memory cache
                _bundleCache[cacheKey] = (bundle, DateTime.UtcNow);
                return bundle;
            }

            throw new ArgumentException(
                "No cached key bundle found for the supplied identity key. " +
                "Pass the recipient's full X3DHPublicBundle (serialized as UTF-8 JSON) as the " +
                "recipientKey argument to CreateSessionAsync to register it, or call " +
                "FetchRecipientKeyBundleAsync on the client when the transport supports it.",
                nameof(recipientKey));
        }

        /// <summary>
        /// Stores a recipient's public key bundle in both the in-memory TTL cache and
        /// on-disk persistence so that subsequent <see cref="CreateSessionAsync"/> calls
        /// with just the identity key can find it without a transport round-trip.
        /// </summary>
        /// <param name="bundle">The validated bundle to cache.</param>
        public async Task CacheRecipientBundleAsync(X3DHPublicBundle bundle)
        {
            ArgumentNullException.ThrowIfNull(bundle);
            if (bundle.IdentityKey == null || bundle.IdentityKey.Length == 0)
                throw new ArgumentException("Bundle must have a non-empty identity key.", nameof(bundle));

            string cacheKey = Convert.ToBase64String(bundle.IdentityKey);

            // Update in-memory cache
            _bundleCache[cacheKey] = (bundle, DateTime.UtcNow);

            // Persist to disk so it survives process restarts
            await _persistenceManager.SaveKeyBundleAsync(bundle);

            LoggingManager.LogInformation("SessionManager",
                $"Cached recipient bundle for identity key {cacheKey[..Math.Min(8, cacheKey.Length)]}");
        }

        /// <summary>
        /// Builds the key exchange message for a chat session this manager opened as the
        /// initiator, addressed to the session's remote party.
        /// </summary>
        /// <exception cref="ArgumentException">
        /// If the session was not opened by this manager as the initiator.
        /// </exception>
        public MailboxMessage CreateKeyExchangeMessage(IChatSession session)
        {
            ThrowIfDisposed();
            ArgumentNullException.ThrowIfNull(session);

            if (session is not ChatSession { InitialMessageData: { } initialMessageData } chatSession)
            {
                throw new ArgumentException(
                    "The session has no key exchange message: it was not opened by this client as the initiator.",
                    nameof(session));
            }

            return _protocolAdapter.CreateKeyExchangeMessage(
                initialMessageData,
                chatSession.RemotePublicKey,
                _identityKeyPair.PublicKey!);
        }

        /// <summary>
        /// Attempts to find the session ID for an incoming message based on the
        /// sender's identity key, enabling O(1) routing.
        /// </summary>
        /// <param name="senderIdentityKey">The sender's long-term identity public key.</param>
        /// <param name="sessionId">The matching session ID, if found.</param>
        /// <returns>True if a matching session was found; false otherwise.</returns>
        public bool TryGetSessionIdBySenderKey(byte[] senderIdentityKey, out string? sessionId)
        {
            if (senderIdentityKey == null || senderIdentityKey.Length == 0)
            {
                sessionId = null;
                return false;
            }

            string indexKey = Convert.ToBase64String(senderIdentityKey);
            return _senderKeyIndex.TryGetValue(indexKey, out sessionId);
        }

        /// <summary>
        /// Registers a chat session in the sender-key index so that incoming
        /// messages from the remote peer can be routed in O(1).
        /// </summary>
        private void IndexChatSession(Messaging.Chat.ChatSession chatSession)
        {
            if (chatSession.RemotePublicKey != null && chatSession.RemotePublicKey.Length > 0)
            {
                string indexKey = Convert.ToBase64String(chatSession.RemotePublicKey);
                _senderKeyIndex[indexKey] = chatSession.SessionId;
            }
        }

        /// <summary>
        /// Removes a chat session from the sender-key index.
        /// </summary>
        private void UnindexChatSession(Messaging.Chat.ChatSession chatSession)
        {
            if (chatSession.RemotePublicKey != null && chatSession.RemotePublicKey.Length > 0)
            {
                string indexKey = Convert.ToBase64String(chatSession.RemotePublicKey);
                _senderKeyIndex.TryRemove(indexKey, out _);
            }
        }

        #region IDisposable Implementation

        /// <summary>
        /// Disposes of resources used by the SessionManager.
        /// </summary>
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Disposes of resources used by the SessionManager.
        /// </summary>
        /// <param name="disposing">True if disposing, false if finalizing.</param>
        protected virtual void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                _operationLock.Dispose();
                _localBundleLock.Dispose();
                _localBundleLoadLock.Dispose();

                // Dispose all active sessions
                foreach (var session in _activeSessions.Values)
                {
                    (session as IDisposable)?.Dispose();
                }

                _activeSessions.Clear();
                _senderKeyIndex.Clear();
                _bundleCache.Clear();
                _persistenceManager?.Dispose();
                _opkManager?.Dispose();
            }

            _disposed = true;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SessionManager));
        }

        #endregion
    }
}