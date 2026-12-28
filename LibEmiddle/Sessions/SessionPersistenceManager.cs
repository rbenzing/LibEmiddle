using System.Security;
using System.Text;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Messaging.Group;
using LibEmiddle.KeyManagement;

namespace LibEmiddle.Sessions
{
    /// <summary>
    /// Provides centralized persistence for all types of cryptographic sessions.
    /// Updated to work with the consolidated GroupSession implementation.
    /// </summary>
    public class SessionPersistenceManager : IDisposable
    {
        private readonly ICryptoProvider _cryptoProvider;
        private readonly string _storagePath;
        private readonly SemaphoreSlim _ioLock = new(1, 1);
        private volatile bool _disposed;

        /// <summary>
        /// The identity whose sessions these are, or null when the caller did not name one.
        /// </summary>
        private readonly byte[]? _identityPublicKey;

        /// <summary>
        /// Short name for <see cref="_identityPublicKey"/>, part of its file and key names.
        /// Both ends of a conversation have the same session ID, so without it two identities
        /// that share a storage directory or a key store overwrite each other.
        /// </summary>
        private readonly string? _owner;

        internal SessionPersistenceManager(ICryptoProvider cryptoProvider, string? storagePath, byte[] identityPublicKey)
            : this(cryptoProvider, storagePath)
        {
            ArgumentNullException.ThrowIfNull(identityPublicKey);
            _identityPublicKey = identityPublicKey.ToArray();
            _owner = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(identityPublicKey))[..16];
        }

        public SessionPersistenceManager(ICryptoProvider cryptoProvider, string? storagePath = null)
        {
            _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));

            // Default path is in the local application data
            _storagePath = storagePath ?? StoragePaths.Sessions;

            // Ensure the storage directory exists
            Directory.CreateDirectory(_storagePath);
        }

        /// <summary>
        /// Saves a chat session to persistent storage.
        /// </summary>
        public async Task<bool> SaveChatSessionAsync(IChatSession session, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(session, nameof(session));

            // Cast to our concrete implementation to access internal state
            if (session is not ChatSession chatSession)
                throw new ArgumentException("Unsupported session type", nameof(session));

            // Serialize the session
            var dto = new SerializedSessionData
            {
                SessionId = chatSession.SessionId,
                SessionType = SessionType.Individual,
                State = chatSession.State,
                CreatedAt = chatSession.CreatedAt,
                LastModifiedAt = DateTime.UtcNow,
                Metadata = new Dictionary<string, string>(chatSession.Metadata)
            };

            // Add specialized data for chat session
            dto.Properties["RemotePublicKey"] = Convert.ToBase64String(chatSession.RemotePublicKey);
            dto.Properties["LocalPublicKey"] = Convert.ToBase64String(chatSession.LocalPublicKey);

            // Get underlying cryptographic session state
            DoubleRatchetSession drSession = chatSession.GetCryptoSessionState();
            dto.CryptoState = SerializeDoubleRatchetSession(drSession);

            // Encrypt and save the session
            return await EncryptAndSaveSessionAsync(dto, ct);
        }

        /// <summary>
        /// Saves a group session to persistent storage using the new consolidated GroupSession.
        /// </summary>
        public async Task<bool> SaveGroupSessionAsync(IGroupSession session, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(session, nameof(session));

            // Cast to our concrete implementation to access internal state
            if (session is not GroupSession groupSession)
                throw new ArgumentException("Unsupported session type", nameof(session));

            try
            {
                return await SaveGroupStateAsync(groupSession, await groupSession.GetSerializedStateAsync(), ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager),
                    $"Failed to save group session {session.SessionId}: {ex.Message}");
                return false;
            }
        }

        /// <summary>
        /// Saves a group session whose state the caller has already serialized, which a group
        /// session does while it holds its own lock.
        /// </summary>
        internal async Task<bool> SaveGroupStateAsync(GroupSession groupSession, string groupState, CancellationToken ct = default)
        {
            try
            {
                // Create the session data container
                var dto = new SerializedSessionData
                {
                    SessionId = groupSession.SessionId,
                    SessionType = SessionType.Group,
                    State = groupSession.State,
                    CreatedAt = groupSession.CreatedAt,
                    LastModifiedAt = DateTime.UtcNow,
                    Metadata = new Dictionary<string, string>()
                };

                // Add group-specific metadata
                dto.Properties["GroupId"] = groupSession.GroupId;
                dto.Properties["CreatorPublicKey"] = Convert.ToBase64String(groupSession.CreatorPublicKey);
                dto.Properties["RotationStrategy"] = groupSession.RotationStrategy.ToString();

                // Store the complete group state
                dto.GroupState = groupState;

                // Encrypt and save the session
                return await EncryptAndSaveSessionAsync(dto, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager),
                    $"Failed to save group session {groupSession.SessionId}: {ex.Message}");
                return false;
            }
        }

        /// <summary>
        /// Loads a chat session from persistent storage.
        /// </summary>
        public async Task<ChatSession?> LoadChatSessionAsync(
            string sessionId,
            IDoubleRatchetProtocol doubleRatchetProtocol,
            CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(sessionId, nameof(sessionId));
            ArgumentNullException.ThrowIfNull(doubleRatchetProtocol, nameof(doubleRatchetProtocol));

            // Load and decrypt the session data
            var dto = await LoadAndDecryptSessionAsync(sessionId, ct);
            if (dto == null || dto.SessionType != SessionType.Individual)
                return null;

            try
            {
                // Extract necessary data
                if (!dto.Properties.TryGetValue("RemotePublicKey", out string? remotePublicKeyBase64) ||
                    !dto.Properties.TryGetValue("LocalPublicKey", out string? localPublicKeyBase64))
                {
                    throw new InvalidOperationException("Missing required keys in session data");
                }

                byte[] remotePublicKey = Convert.FromBase64String(remotePublicKeyBase64);
                byte[] localPublicKey = Convert.FromBase64String(localPublicKeyBase64);

                // Deserialize crypto session
                var drSession = DeserializeDoubleRatchetSession(dto.CryptoState);

                // Create session
                var chatSession = new ChatSession(
                    drSession,
                    remotePublicKey,
                    localPublicKey,
                    doubleRatchetProtocol);

                // load the metadata
                foreach (var item in dto.Metadata)
                {
                    chatSession.SetMetadata(item.Key, item.Value);
                }

                // return the chat session
                return chatSession;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to load chat session {sessionId}: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Loads group session state as a string for the new consolidated GroupSession.
        /// This method is used by SessionManager to restore GroupSession state.
        /// </summary>
        public async Task<string?> LoadGroupSessionStateAsync(string sessionId, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(sessionId, nameof(sessionId));

            try
            {
                // Load and decrypt the session data
                var dto = await LoadAndDecryptSessionAsync(sessionId, ct);
                if (dto?.SessionType != SessionType.Group || string.IsNullOrEmpty(dto.GroupState))
                {
                    LoggingManager.LogWarning(nameof(SessionPersistenceManager),
                        $"No valid group state found for session {sessionId}");
                    return null;
                }

                return dto.GroupState;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager),
                    $"Failed to load group session state {sessionId}: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Legacy method - loads a group session using the old multi-component approach.
        /// This is kept for backward compatibility but will use the new GroupSession internally.
        /// </summary>
        public async Task<IGroupSession?> LoadGroupSessionAsync(
            string sessionId,
            KeyPair identityKeyPair,
            CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(sessionId, nameof(sessionId));

            try
            {
                // Load the group state using the new method
                string? groupState = await LoadGroupSessionStateAsync(sessionId, ct);
                if (string.IsNullOrEmpty(groupState))
                    return null;

                // Parse the group state to extract the group ID
                var sessionState = JsonSerialization.Deserialize<GroupSessionState>(groupState);
                if (sessionState?.GroupId == null)
                    return null;

                // Create a new consolidated GroupSession
                var groupSession = new GroupSession(
                    sessionState.GroupId,
                    sessionState.GroupInfo?.GroupName ?? "Untitled",
                    identityKeyPair,
                    sessionState.RotationStrategy);

                // Restore the session state
                bool restored = await groupSession.RestoreSerializedStateAsync(groupState);
                if (!restored)
                {
                    LoggingManager.LogError(nameof(SessionPersistenceManager),
                        $"Failed to restore group session state for {sessionId}");
                    return null;
                }

                return groupSession;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager),
                    $"Failed to load group session {sessionId}: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Deletes a session from persistent storage.
        /// </summary>
        public async Task<bool> DeleteSessionAsync(string sessionId, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(sessionId, nameof(sessionId));

            string filePath = GetSessionFilePath(sessionId, _owner);

            bool lockAcquired = false;
            try
            {
                // A file from before files were named after their owner is deleted only if it
                // is this identity's: it may belong to the other end of the conversation.
                bool ownsEarlierFile = _owner != null && await ReadOwnSessionAsync(sessionId, null, ct) != null;

                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;

                bool deleted = false;
                if (ownsEarlierFile)
                {
                    KeyStorage.SecureDeleteFile(GetSessionFilePath(sessionId, null));
                    deleted = true;
                }

                if (File.Exists(filePath))
                {
                    KeyStorage.SecureDeleteFile(filePath);
                    deleted = true;
                }

                return deleted;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to delete session {sessionId}: {ex.Message}");
                return false;
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();
            }
        }

        /// <summary>
        /// Lists all available session IDs in storage.
        /// </summary>
        public async Task<string?[]> ListSessionsAsync(CancellationToken ct = default)
        {
            bool lockAcquired = false;
            try
            {
                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;

                if (!Directory.Exists(_storagePath))
                    return Array.Empty<string>();

                var files = Directory.GetFiles(_storagePath, "*.session");
                var sessionIds = files
                    .Select(Path.GetFileNameWithoutExtension)
                    .Where(name => !string.IsNullOrEmpty(name))
                    .Select(name =>
                    {
                        // "{id}.{owner}", or "{id}" for a file from before owners were named.
                        // URL-safe base64 has no '.', so the parts cannot be confused.
                        string[] parts = name!.Split('.');
                        if (parts.Length > 1 && _owner != null && parts[1] != _owner)
                            return null;

                        try
                        {
                            // Reverse the URL-safe base64 encoding applied in GetSessionFilePath
                            string padded = parts[0].Replace('-', '+').Replace('_', '/');
                            int pad = padded.Length % 4;
                            if (pad != 0) padded += new string('=', 4 - pad);
                            return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(padded));
                        }
                        catch
                        {
                            return null; // skip files with non-base64 names (e.g. leftover from old format)
                        }
                    })
                    .Where(id => id != null)
                    .Cast<string>()
                    .Distinct()
                    .ToArray();

                return sessionIds ?? Array.Empty<string>();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to list sessions: {ex.Message}");
                return Array.Empty<string>();
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();
            }
        }

        #region Helper Methods

        private async Task<bool> EncryptAndSaveSessionAsync(SerializedSessionData dto, CancellationToken ct = default)
        {
            // Serialize to JSON
            string json = JsonSerialization.Serialize(dto);
            byte[] data = Encoding.UTF8.GetBytes(json);

            byte[] nonce = _cryptoProvider.GenerateRandomBytes(Constants.NONCE_SIZE);
            byte[]? key = null;
            bool lockAcquired = false;
            try
            {
                string filePath = GetSessionFilePath(dto.SessionId, _owner);

                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;

                // A session keeps one storage key, stored before the first file that needs it.
                // A new key on every save would have to be written separately from the file,
                // and a crash between the two writes would leave the session unreadable.
                string keyId = GetStorageKeyId(dto.SessionId, _owner);
                key = await _cryptoProvider.RetrieveKeyAsync(keyId);
                if (key == null)
                {
                    key = _cryptoProvider.GenerateRandomBytes(32);
                    if (!await _cryptoProvider.StoreKeyAsync(keyId, key))
                    {
                        LoggingManager.LogError(nameof(SessionPersistenceManager),
                            $"Failed to store encryption key for session {dto.SessionId}");
                        return false;
                    }
                }

                // Encrypt the data
                byte[] encryptedData = _cryptoProvider.Encrypt(data, key, nonce, null);

                // Generate file metadata
                var metadata = new KeyFileMetadata
                {
                    KeyId = dto.SessionId,
                    Nonce = nonce,
                    CreatedAt = dto.CreatedAt,
                    UpdatedAt = dto.LastModifiedAt,
                    Version = $"{ProtocolVersion.MAJOR_VERSION}.{ProtocolVersion.MINOR_VERSION}"
                };

                string metadataJson = JsonSerialization.Serialize(metadata);

                // Write beside the file and then replace it, so that a crash leaves either the
                // old state or the new one.
                string tempPath = filePath + ".tmp";
                using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var writer = new BinaryWriter(fs))
                {
                    // Write metadata length and metadata
                    byte[] metadataBytes = Encoding.UTF8.GetBytes(metadataJson);
                    writer.Write(metadataBytes.Length);
                    writer.Write(metadataBytes);

                    // Write encrypted data
                    writer.Write(encryptedData);
                    writer.Flush();
                    fs.Flush(flushToDisk: true);
                }

                File.Move(tempPath, filePath, overwrite: true);
                return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to save session {dto.SessionId}: {ex.Message}");
                return false;
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();

                // Clear sensitive data
                SecureMemory.SecureClear(data);
                if (key != null)
                    SecureMemory.SecureClear(key);
            }
        }

        private async Task<SerializedSessionData?> LoadAndDecryptSessionAsync(string sessionId, CancellationToken ct = default)
        {
            if (_owner == null || File.Exists(GetSessionFilePath(sessionId, _owner)))
                return await ReadOwnSessionAsync(sessionId, _owner, ct);

            SerializedSessionData? earlier = await ReadOwnSessionAsync(sessionId, null, ct);
            if (earlier != null && await EncryptAndSaveSessionAsync(earlier, ct))
            {
                // Left behind, it would be an out-of-date copy of the ratchet state.
                KeyStorage.SecureDeleteFile(GetSessionFilePath(sessionId, null));
            }

            return earlier;
        }

        /// <summary>
        /// Reads the file for a session ID, or returns null if there is none, it cannot be
        /// read, or it belongs to another identity.
        /// </summary>
        private async Task<SerializedSessionData?> ReadOwnSessionAsync(string sessionId, string? owner, CancellationToken ct)
        {
            string filePath = GetSessionFilePath(sessionId, owner);

            bool lockAcquired = false;
            try
            {
                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;

                if (!File.Exists(filePath))
                    return null;

                // Read the file using binary approach
                string metadataJson;
                byte[] encryptedData;

                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var reader = new BinaryReader(fs))
                {
                    // Read metadata length and metadata
                    int metadataLength = reader.ReadInt32();
                    byte[] metadataBytes = reader.ReadBytes(metadataLength);
                    metadataJson = Encoding.UTF8.GetString(metadataBytes);

                    if (string.IsNullOrEmpty(metadataJson))
                        throw new InvalidDataException("Session file is corrupted");

                    // Read encrypted data
                    encryptedData = reader.ReadBytes((int)(fs.Length - fs.Position));
                }

                // Parse metadata
                var metadata = JsonSerialization.Deserialize<KeyFileMetadata>(metadataJson);
                if (metadata == null)
                    throw new InvalidDataException("Failed to parse session metadata");

                // Retrieve the encryption key
                byte[]? key = await _cryptoProvider.RetrieveKeyAsync(GetStorageKeyId(sessionId, owner));
                if (key == null)
                    throw new SecurityException($"Session key not found for {sessionId}");

                try
                {
                    // Decrypt the data
                    byte[] decryptedData = _cryptoProvider.Decrypt(encryptedData, key, metadata.Nonce, null);

                    // Deserialize the session data
                    string json = Encoding.UTF8.GetString(decryptedData);
                    var dto = JsonSerialization.Deserialize<SerializedSessionData>(json);

                    return dto != null && IsOwn(dto) ? dto : null;
                }
                finally
                {
                    // Clear sensitive data
                    SecureMemory.SecureClear(key);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to load session {sessionId}: {ex.Message}");
                return null;
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();
            }
        }

        /// <summary>
        /// Saves a recipient's public key bundle indexed by their Ed25519 identity key.
        /// Bundles are public information and are stored as plain JSON.
        /// </summary>
        public async Task SaveKeyBundleAsync(X3DHPublicBundle bundle, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(bundle, nameof(bundle));
            if (bundle.IdentityKey == null || bundle.IdentityKey.Length == 0)
                throw new ArgumentException("Bundle must have a non-empty identity key.", nameof(bundle));

            string filePath = GetBundleFilePath(bundle.IdentityKey);
            string json = JsonSerialization.Serialize(bundle);

            bool lockAcquired = false;
            try
            {
                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;
                await File.WriteAllTextAsync(filePath, json, System.Text.Encoding.UTF8, ct);
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();
            }
        }

        /// <summary>
        /// Loads a previously saved recipient bundle by their Ed25519 identity key.
        /// Returns null if no bundle was found.
        /// </summary>
        public async Task<X3DHPublicBundle?> LoadKeyBundleByIdentityKeyAsync(byte[] identityKey, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(identityKey, nameof(identityKey));

            string filePath = GetBundleFilePath(identityKey);

            bool lockAcquired = false;
            try
            {
                await _ioLock.WaitAsync(ct).ConfigureAwait(false);
                lockAcquired = true;

                if (!File.Exists(filePath))
                    return null;

                string json = await File.ReadAllTextAsync(filePath, System.Text.Encoding.UTF8, ct);
                return JsonSerialization.Deserialize<X3DHPublicBundle>(json);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LoggingManager.LogError(nameof(SessionPersistenceManager), $"Failed to load key bundle: {ex.Message}");
                return null;
            }
            finally
            {
                if (lockAcquired)
                    _ioLock.Release();
            }
        }

        private static string GetStorageKeyId(string sessionId, string? owner) =>
            owner == null ? $"session:{sessionId}" : $"session:{owner}:{sessionId}";

        /// <summary>Whether stored session data belongs to this manager's identity.</summary>
        private bool IsOwn(SerializedSessionData dto)
        {
            if (_identityPublicKey == null)
                return true;

            string identity = Convert.ToBase64String(_identityPublicKey);
            if (dto.SessionType != SessionType.Group)
                return dto.Properties.TryGetValue("LocalPublicKey", out string? local) && local == identity;

            // A group session holds a receive key for its own user, filed under their identity.
            return !string.IsNullOrEmpty(dto.GroupState) &&
                   JsonSerialization.Deserialize<GroupSessionState>(dto.GroupState)?
                       .KeyState?.ReceiverStates.ContainsKey(identity) == true;
        }

        private string GetSessionFilePath(string sessionId, string? owner)
        {
            // Reject session IDs that contain path traversal sequences or directory separators.
            // Base64 encoding below makes traversal impossible at the filesystem level, but we
            // also reject explicitly so callers receive a clear error rather than silent re-mapping.
            if (sessionId.Contains("..") ||
                sessionId.Contains(Path.DirectorySeparatorChar) ||
                sessionId.Contains(Path.AltDirectorySeparatorChar))
            {
                throw new ArgumentException(
                    "Session ID must not contain path traversal sequences or directory separators.",
                    nameof(sessionId));
            }

            // Base64-encode the UTF-8 bytes of the session ID — this guarantees filename safety
            // regardless of what characters the session ID contains, including path separators and "..".
            string encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(sessionId))
                .Replace('+', '-').Replace('/', '_').Replace("=", "");
            string name = owner == null ? encoded : $"{encoded}.{owner}";
            string candidate = Path.Combine(_storagePath, $"{name}.session");

            // Canonicalize and assert containment — defense in depth against symlink and edge cases.
            string canonical = Path.GetFullPath(candidate);
            string storageCanonical = Path.GetFullPath(_storagePath);
            if (!canonical.StartsWith(storageCanonical + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                && canonical != storageCanonical)
            {
                throw new ArgumentException($"Session ID resolves outside storage path.", nameof(sessionId));
            }

            return canonical;
        }

        private string GetBundleFilePath(byte[] identityKey)
        {
            // Use URL-safe base64 (no +, /, =) so it is safe as a filename
            string b64 = Convert.ToBase64String(identityKey)
                .Replace('+', '-').Replace('/', '_').Replace("=", "");
            return Path.Combine(_storagePath, $"bundle-{b64}.bundle");
        }

        private static string SerializeDoubleRatchetSession(DoubleRatchetSession session) =>
            JsonSerialization.Serialize(DoubleRatchetSessionMapper.ToDto(session));

        private static DoubleRatchetSession DeserializeDoubleRatchetSession(string json)
        {
            var dto = JsonSerialization.Deserialize<DoubleRatchetSessionDto>(json);
            if (dto == null)
                throw new InvalidDataException("Failed to deserialize Double Ratchet session");

            return DoubleRatchetSessionMapper.FromDto(dto);
        }

        #endregion

        // IDisposable implementation
        protected virtual void Dispose(bool disposing)
        {
            if (_disposed) return;

            if (disposing)
            {
                _ioLock?.Dispose();
            }

            _disposed = true;
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }
}