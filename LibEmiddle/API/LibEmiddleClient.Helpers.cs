using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Crypto.PostQuantum;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.Domain.Exceptions;
using LibEmiddle.KeyManagement;
using LibEmiddle.Messaging.Group;
using LibEmiddle.MultiDevice;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;
using LibEmiddle.Messaging.Transport;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Diagnostics;

namespace LibEmiddle.API;

public sealed partial class LibEmiddleClient
{
    /// <summary>
    /// Scopes identity key IDs to the configured identity path (or session path as fallback)
    /// so that multiple clients in the same process don't overwrite each other's keys.
    /// </summary>
    private string IdentityKeyScope => _options.IdentityKeyPath
        ?? _options.SessionStoragePath
        ?? "default";

    /// <summary>
    /// Turns the configured key exchange mode into the handshake policy, refusing any
    /// configuration that could not be honoured.
    /// </summary>
    /// <exception cref="LibEmiddleException">
    /// With <see cref="LibEmiddleErrorCode.UnsupportedConfiguration"/> if the key exchange
    /// configuration is not implemented or not available on this platform.
    /// </exception>
    private X3DHOptions CreateHandshakePolicy()
    {
        List<string> errors = _options.GetKeyExchangeErrors();
        if (errors.Count > 0)
        {
            throw new LibEmiddleException(
                "Unsupported key exchange configuration: " + string.Join(" ", errors),
                LibEmiddleErrorCode.UnsupportedConfiguration);
        }

        bool hybrid = _options.KeyExchangeMode == KeyExchangeMode.Hybrid;

        return new X3DHOptions
        {
            CipherSuite = hybrid ? CipherSuite.HybridMlKem1024MlDsa87 : CipherSuite.Classical,
            MinimumProtocolVersion = _options.SecurityPolicy.MinimumProtocolVersion,
            PostQuantumIdentityKeyPair = hybrid ? LoadOrGeneratePostQuantumIdentityKey() : null
        };
    }

    /// <summary>
    /// Loads this client's long-term ML-DSA-87 identity key, generating and persisting one
    /// on first use. Only the 32-byte private seed is stored; the public key is derived from it.
    /// </summary>
    private KeyPair LoadOrGeneratePostQuantumIdentityKey()
    {
        const PostQuantumAlgorithm algorithm = PostQuantumAlgorithm.MlDsa87;
        string seedKeyId = $"libemiddle:identity:{IdentityKeyScope}:mldsa87:seed";

        try
        {
            var seed = _cryptoProvider.RetrieveKeyAsync(seedKeyId).GetAwaiter().GetResult();

            if (seed?.Length == Constants.ML_DSA_87_PRIVATE_SEED_SIZE)
            {
                LoggingManager.LogInformation(nameof(LibEmiddleClient), "Loaded existing ML-DSA-87 identity key");
                return new KeyPair(PostQuantumPrimitives.DeriveSignaturePublicKey(algorithm, seed), seed);
            }
        }
        catch (Exception ex)
        {
            LoggingManager.LogWarning(nameof(LibEmiddleClient),
                $"Failed to load ML-DSA-87 identity key: {ex.Message}. Generating new key.");
        }

        // Generate and persist a new key pair
        var keyPair = PostQuantumPrimitives.GenerateSignatureKeyPair(algorithm);

        try
        {
            _cryptoProvider.StoreKeyAsync(seedKeyId, keyPair.PrivateKey).GetAwaiter().GetResult();
            LoggingManager.LogInformation(nameof(LibEmiddleClient), "Generated and persisted new ML-DSA-87 identity key");
        }
        catch (Exception ex)
        {
            LoggingManager.LogWarning(nameof(LibEmiddleClient),
                $"Failed to persist ML-DSA-87 identity key: {ex.Message}. Key will be ephemeral this session.");
        }

        return keyPair;
    }

    private KeyPair LoadOrGenerateIdentityKey()
    {
        // CryptoProvider.RetrieveKeyAsync / StoreKeyAsync are backed by Task.FromResult
        // (synchronous, no SynchronizationContext involved), so .GetResult() is safe here.
        string privateKeyId = $"libemiddle:identity:{IdentityKeyScope}:private";
        string publicKeyId  = $"libemiddle:identity:{IdentityKeyScope}:public";

        try
        {
            var privateKeyBytes = _cryptoProvider.RetrieveKeyAsync(privateKeyId).GetAwaiter().GetResult();

            if (privateKeyBytes?.Length == Constants.ED25519_PRIVATE_KEY_SIZE)
            {
                // The private key is the authority: an Ed25519 private key determines its public
                // key. The separately stored public key is never trusted on its own, because the
                // two are written one after the other and a failed or interleaved write can
                // leave a public key on disk that belongs to a different private key. Using
                // such a pair would make every signature this client produces unverifiable.
                byte[] publicKeyBytes = Sodium.GetEd25519PublicKey(privateKeyBytes);
                RepairStoredIdentityPublicKey(publicKeyId, publicKeyBytes);

                LoggingManager.LogInformation(nameof(LibEmiddleClient), "Loaded existing identity key");
                return new KeyPair { PrivateKey = privateKeyBytes, PublicKey = publicKeyBytes };
            }
        }
        catch (Exception ex)
        {
            LoggingManager.LogWarning(nameof(LibEmiddleClient),
                $"Failed to load identity key: {ex.Message}. Generating new key.");
        }

        // Generate and persist a new key pair
        var keyPair = Sodium.GenerateEd25519KeyPair();

        try
        {
            // Store the public key only once the private key is safely stored, so a failed
            // private-key write cannot leave a public key that has no matching private key.
            bool stored = _cryptoProvider.StoreKeyAsync(privateKeyId, keyPair.PrivateKey!).GetAwaiter().GetResult()
                && _cryptoProvider.StoreKeyAsync(publicKeyId, keyPair.PublicKey!).GetAwaiter().GetResult();

            if (stored)
            {
                LoggingManager.LogInformation(nameof(LibEmiddleClient), "Generated and persisted new identity key");
            }
            else
            {
                LoggingManager.LogWarning(nameof(LibEmiddleClient),
                    "Failed to persist identity key. Key will be ephemeral this session.");
            }
        }
        catch (Exception ex)
        {
            LoggingManager.LogWarning(nameof(LibEmiddleClient),
                $"Failed to persist identity key: {ex.Message}. Key will be ephemeral this session.");
        }

        return keyPair;
    }

    /// <summary>
    /// Rewrites the stored identity public key if it is missing or does not belong to the
    /// stored private key. Best effort: the client already holds the correct key in memory.
    /// </summary>
    private void RepairStoredIdentityPublicKey(string publicKeyId, byte[] correctPublicKey)
    {
        try
        {
            var storedPublicKey = _cryptoProvider.RetrieveKeyAsync(publicKeyId).GetAwaiter().GetResult();
            if (storedPublicKey != null && CryptographicOperations.FixedTimeEquals(storedPublicKey, correctPublicKey))
                return;

            LoggingManager.LogSecurityEvent(nameof(LibEmiddleClient),
                "The stored identity public key was missing or did not belong to the stored private key; " +
                "it has been replaced with the key derived from the private key.");
            _cryptoProvider.StoreKeyAsync(publicKeyId, correctPublicKey).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            LoggingManager.LogWarning(nameof(LibEmiddleClient),
                $"Could not repair the stored identity public key: {ex.Message}");
        }
    }

    private IMailboxTransport CreateTransport()
    {
        // Allow callers to inject a custom transport (primarily for testing).
        if (_options.CustomTransport != null)
            return _options.CustomTransport;

        return _options.TransportType switch
        {
            TransportType.InMemory => new InMemoryMailboxTransport(_cryptoProvider),
            TransportType.Http => new HttpMailboxTransport(_cryptoProvider, new HttpClient(), _options.ServerEndpoint ?? "http://localhost:8080"),
            TransportType.WebSocket => CreateWebSocketTransport(),
            _ => new InMemoryMailboxTransport(_cryptoProvider)
        };
    }

    private IMailboxTransport CreateWebSocketTransport()
    {
        // For WebSocket transport, we would need a WebSocketMailboxTransport implementation
        // For now, fall back to HTTP transport as WebSocket transport needs server-side support
        LoggingManager.LogWarning(nameof(LibEmiddleClient), "WebSocket transport not fully implemented, falling back to HTTP");
        return new HttpMailboxTransport(_cryptoProvider, new HttpClient(), _options.ServerEndpoint ?? "ws://localhost:8080");
    }

    private void OnMailboxMessageReceived(object? sender, MailboxMessageEventArgs e)
    {
        // Always forward the raw event to client consumers first so they are notified
        // regardless of whether internal routing succeeds.
        try
        {
            MessageReceived?.Invoke(this, e);
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient), $"Error notifying MessageReceived subscribers for message {e.Message.Id}: {ex.Message}");
        }

        // Queue the message for routing. Routing is not started here: messages are routed
        // strictly in the order they arrived, by RouteIncomingMailboxMessagesAsync.
        try
        {
            if (!_incomingMessages.Writer.TryWrite(e.Message))
            {
                // The queue is full, or the client is being disposed. Waiting here holds the
                // polling loop back until routing has caught up.
                _incomingMessages.Writer.WriteAsync(e.Message).AsTask().GetAwaiter().GetResult();
            }
        }
        catch (System.Threading.Channels.ChannelClosedException)
        {
            LoggingManager.LogDebug(nameof(LibEmiddleClient),
                $"Message {e.Message.Id} arrived while the client was being disposed and was not routed");
        }
    }

    /// <summary>
    /// Routes queued messages one at a time until the client is disposed.
    /// </summary>
    private async Task RouteIncomingMailboxMessagesAsync()
    {
        await foreach (MailboxMessage message in _incomingMessages.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            // Never throws: one bad message must not stop the messages behind it.
            await RouteIncomingMailboxMessageAsync(message).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Routes an incoming <see cref="MailboxMessage"/> to the correct processing method
    /// based on its <see cref="MessageType"/>.
    /// Errors are logged and swallowed — a single bad message must never halt polling.
    /// </summary>
    /// <param name="message">The incoming mailbox message.</param>
    private async Task RouteIncomingMailboxMessageAsync(MailboxMessage message)
    {
        try
        {
            switch (message.Type)
            {
                case MessageType.Chat:
                    await RouteChatMessageAsync(message);
                    break;

                case MessageType.KeyExchange:
                    await RouteKeyExchangeMessageAsync(message);
                    break;

                case MessageType.GroupChat:
                    await RouteGroupMessageAsync(message);
                    break;

                case MessageType.DeliveryReceipt:
                case MessageType.ReadReceipt:
                case MessageType.DeviceSync:
                case MessageType.DeviceRevocation:
                case MessageType.Control:
                case MessageType.SenderKeyDistribution:
                case MessageType.SenderKeyRequest:
                case MessageType.PreKeyBundle:
                case MessageType.FileTransfer:
                    // These types are handled at a higher level (e.g., transport or device layer)
                    // or are informational; no additional routing needed here.
                    LoggingManager.LogDebug(nameof(LibEmiddleClient),
                        $"Received message {message.Id} of type {message.Type} — no routing action");
                    break;

                default:
                    LoggingManager.LogWarning(nameof(LibEmiddleClient),
                        $"Received message {message.Id} with unrecognised type {message.Type} — skipping");
                    break;
            }
        }
        catch (Exception ex)
        {
            // Log and continue — do NOT rethrow.
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Unhandled error routing message {message.Id} (type={message.Type}): {ex.Message}");
        }
    }

    /// <summary>
    /// Answers a key exchange message, creating the chat session on this side, and tells the
    /// application about the new session.
    /// </summary>
    private async Task RouteKeyExchangeMessageAsync(MailboxMessage message)
    {
        IChatSession? session = await ProcessKeyExchangeMessageAsync(message);
        if (session == null)
        {
            // Already answered (the application did it, or the message was delivered twice),
            // or not answerable. ProcessKeyExchangeMessageAsync logged which.
            LoggingManager.LogDebug(nameof(LibEmiddleClient),
                $"Key exchange message {message.Id} did not create a session");
            return;
        }

        // Raised here, in the routing loop, and not on another thread: the handler has to
        // finish subscribing to the session before the peer's first message is routed.
        try
        {
            ChatSessionEstablished?.Invoke(this, new ChatSessionEstablishedEventArgs(session));
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Error notifying ChatSessionEstablished subscribers for session {session.SessionId}: {ex.Message}");
        }
    }

    /// <summary>
    /// Routes a chat-type mailbox message to its session. The decrypted text is delivered
    /// through the session's <c>MessageReceived</c> event.
    /// </summary>
    private async Task RouteChatMessageAsync(MailboxMessage message)
    {
        try
        {
            var result = await ProcessChatMessageAsync(message.EncryptedPayload, raiseSessionEvent: true);
            if (result != null)
            {
                LoggingManager.LogDebug(nameof(LibEmiddleClient),
                    $"Routed and decrypted chat message {message.Id}");
            }
            else
            {
                LoggingManager.LogWarning(nameof(LibEmiddleClient),
                    $"Chat message {message.Id} could not be decrypted (no matching session)");
            }
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Error processing chat message {message.Id}: {ex.Message}");
        }
    }

    /// <summary>
    /// Routes a group-chat mailbox message to <see cref="ProcessGroupMessageAsync"/>.
    /// The <see cref="EncryptedGroupMessage"/> is reconstructed from the fields available
    /// in the <see cref="MailboxMessage"/>: the ciphertext/nonce come from
    /// <see cref="MailboxMessage.EncryptedPayload"/>, the group identifier comes from
    /// <see cref="MailboxMessage.Metadata"/> (key <c>"GroupId"</c>), and the sender
    /// identity key comes from <see cref="MailboxMessage.SenderKey"/>.
    /// </summary>
    /// <remarks>
    /// This route cannot currently succeed. The <see cref="EncryptedGroupMessage"/> it builds
    /// sets neither <see cref="EncryptedGroupMessage.Signature"/> (so it is rejected outright by
    /// the mandatory signature check in <c>GroupSession.ValidateGroupMessage</c>) nor
    /// <see cref="EncryptedGroupMessage.RotationEpoch"/> (which is left at its default of 0,
    /// while a genuine sender's real epoch is always non-zero, so even a signed message
    /// reconstructed this way would fail AES decryption on mismatched associated data). This is
    /// pre-existing and predates mandatory group signature verification — nothing in the library
    /// sends a <see cref="MailboxMessage"/> that reaches this method, and no test exercises it.
    /// Do not treat this as a working receive path; fixing it is out of scope here.
    /// </remarks>
    private async Task RouteGroupMessageAsync(MailboxMessage message)
    {
        try
        {
            // Extract GroupId from message metadata.
            string? groupId = null;
            message.Metadata?.TryGetValue("GroupId", out groupId);

            if (string.IsNullOrEmpty(groupId))
            {
                LoggingManager.LogWarning(nameof(LibEmiddleClient),
                    $"Group message {message.Id} is missing GroupId metadata — cannot route");
                return;
            }

            // Reconstruct EncryptedGroupMessage from mailbox message fields.
            var encryptedGroupMessage = new EncryptedGroupMessage
            {
                MessageId = message.EncryptedPayload.MessageId ?? message.Id,
                GroupId = groupId,
                SenderIdentityKey = message.SenderKey,
                Ciphertext = message.EncryptedPayload.Ciphertext ?? Array.Empty<byte>(),
                Nonce = message.EncryptedPayload.Nonce ?? Array.Empty<byte>(),
                Timestamp = message.Timestamp,
            };

            var result = await ProcessGroupMessageAsync(encryptedGroupMessage);
            if (result != null)
            {
                LoggingManager.LogDebug(nameof(LibEmiddleClient),
                    $"Routed and decrypted group message {message.Id} for group {groupId}");
            }
            else
            {
                LoggingManager.LogWarning(nameof(LibEmiddleClient),
                    $"Group message {message.Id} for group {groupId} could not be decrypted");
            }
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient),
                $"Error processing group message {message.Id}: {ex.Message}");
        }
    }

    private void EnsureInitialized()
    {
        if (!_initialized)
            throw new InvalidOperationException("Client must be initialized before use. Call InitializeAsync() first.");
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(LibEmiddleClient));
    }
}
