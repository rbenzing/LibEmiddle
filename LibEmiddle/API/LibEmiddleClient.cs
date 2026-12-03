using System.Security.Cryptography;
using LibEmiddle.Abstractions;
using LibEmiddle.Core;
using LibEmiddle.Crypto;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;
using LibEmiddle.KeyManagement;
using LibEmiddle.Messaging.Group;
using LibEmiddle.MultiDevice;
using LibEmiddle.Protocol;
using LibEmiddle.Sessions;
using LibEmiddle.Messaging.Transport;
using LibEmiddle.Messaging.Chat;
using LibEmiddle.Diagnostics;

namespace LibEmiddle.API;

/// <summary>
/// Main client interface for LibEmiddle providing end-to-end encrypted messaging
/// capabilities with support for individual chats, group messaging, and multi-device synchronization.
/// Updated to work with the consolidated GroupSession implementation.
/// </summary>
public sealed partial class LibEmiddleClient : ILibEmiddleClient, IAsyncDisposable
{
    private readonly LibEmiddleClientOptions _options;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly KeyPair _identityKeyPair;
    private readonly X3DHProtocol _x3dhProtocol;
    private readonly SessionManager _sessionManager;
    private readonly DeviceManager _deviceManager;
    private readonly IMailboxTransport _transport;
    private readonly KeyManager _keyManager;
    private readonly MailboxManager _mailboxManager;

    // v2.5 - Diagnostics system (optional)
    private readonly Lazy<ILibEmiddleDiagnostics?> _diagnostics;

    private volatile bool _disposed;
    private bool _initialized;
    private bool _isListening;

    /// <summary>
    /// Gets the client's identity public key.
    /// </summary>
    public byte[] IdentityPublicKey => _identityKeyPair.PublicKey;

    /// <summary>
    /// Gets the current device manager for multi-device operations.
    /// </summary>
    public IDeviceManager DeviceManager => _deviceManager;

    /// <summary>
    /// Event raised when a new message is received.
    /// </summary>
    public event EventHandler<MailboxMessageEventArgs>? MessageReceived;

    /// <inheritdoc/>
    public event EventHandler<ChatSessionEstablishedEventArgs>? ChatSessionEstablished;

    /// <summary>
    /// Messages that arrived through the transport, waiting to be routed. They are routed one
    /// at a time and in arrival order: a key exchange message must have created its session
    /// before the chat message behind it looks that session up. The channel is bounded; when
    /// it is full the mailbox polling loop waits, which is the backpressure wanted.
    /// </summary>
    private readonly System.Threading.Channels.Channel<MailboxMessage> _incomingMessages =
        System.Threading.Channels.Channel.CreateBounded<MailboxMessage>(
            new System.Threading.Channels.BoundedChannelOptions(1024)
            {
                SingleReader = true,
                FullMode = System.Threading.Channels.BoundedChannelFullMode.Wait
            });

    private readonly Task _incomingMessageRouting;

    /// <summary>
    /// Gets whether the client is currently listening for incoming messages.
    /// </summary>
    public bool IsListening => _isListening;

    /// <summary>
    /// Gets the diagnostic and health monitoring interface (v2.5).
    /// Returns null if health monitoring is not enabled in the feature flags.
    /// </summary>
    public ILibEmiddleDiagnostics? Diagnostics => _diagnostics.Value;

    /// <summary>
    /// Initializes a new instance of the LibEmiddleClient.
    /// </summary>
    /// <param name="options">Configuration options for the client</param>
    /// <exception cref="ArgumentNullException">Thrown when options is null</exception>
    public LibEmiddleClient(LibEmiddleClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));

        try
        {
            // Initialize libsodium
            Sodium.Initialize();

            // Create crypto provider
            _cryptoProvider = new CryptoProvider();

            // Load or generate identity key pair
            _identityKeyPair = LoadOrGenerateIdentityKey();

            // Create key manager
            _keyManager = new KeyManager(_cryptoProvider);

            // Create protocols. The handshake policy is resolved first so that a key exchange
            // mode the client cannot honour stops construction instead of being ignored.
            _x3dhProtocol = new X3DHProtocol(_cryptoProvider, CreateHandshakePolicy());
            var doubleRatchetProtocol = new DoubleRatchetProtocol();

            // Create session manager
            _sessionManager = new SessionManager(
                _cryptoProvider,
                _x3dhProtocol,
                doubleRatchetProtocol,
                _identityKeyPair,
                _options.SessionStoragePath);

            // Create device linking service and device manager
            var deviceLinkingService = new DeviceLinkingService(_cryptoProvider);
            var syncMessageValidator = new SyncMessageValidator(_cryptoProvider);
            _deviceManager = new DeviceManager(
                _identityKeyPair,
                deviceLinkingService,
                _cryptoProvider,
                syncMessageValidator);

            // Create transport
            _transport = CreateTransport();

            // Create mailbox manager with the transport and protocols
            _mailboxManager = new MailboxManager(_identityKeyPair, _transport, doubleRatchetProtocol, _cryptoProvider);

            // Wire up mailbox manager events
            _incomingMessageRouting = Task.Run(RouteIncomingMailboxMessagesAsync);
            _mailboxManager.MessageReceived += OnMailboxMessageReceived;

            // Initialize diagnostics system - lazy initialization
            _diagnostics = new Lazy<ILibEmiddleDiagnostics?>(() =>
            {
                Uri.TryCreate(_options.ServerEndpoint, UriKind.Absolute, out Uri? serverEndpoint);
                var diagnosticsImpl = new LibEmiddleDiagnostics(_options.KeyExchangeMode, serverEndpoint);

                // Record client initialization event
                diagnosticsImpl.RecordEvent(Domain.Diagnostics.DiagnosticEvent.OperationCompleted(
                    "LibEmiddleClient", "ClientInitialized", 0));

                return diagnosticsImpl;
            });

            LoggingManager.LogInformation(nameof(LibEmiddleClient), "LibEmiddle client initialized successfully");
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient), $"Failed to initialize client: {ex.Message}");
            Dispose();
            throw;
        }
    }

    /// <summary>
    /// Initializes the client and prepares it for use.
    /// </summary>
    /// <returns>True if initialization was successful</returns>
    public async Task<bool> InitializeAsync()
    {
        ThrowIfDisposed();

        if (_initialized)
            return true;

        try
        {
            // Initialize transport
            if (_transport is IAsyncInitializable asyncTransport)
            {
                await asyncTransport.InitializeAsync();
            }

            _initialized = true;
            LoggingManager.LogInformation(nameof(LibEmiddleClient), "Client initialization completed");
            return true;
        }
        catch (Exception ex)
        {
            LoggingManager.LogError(nameof(LibEmiddleClient), $"Client initialization failed: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Asynchronously releases all resources used by the client, including stopping
    /// any active transport listening and mailbox polling before disposing components.
    /// Callers should prefer <c>await using var client = …</c> over the synchronous <see cref="Dispose()"/>.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        await DisposeAsyncCore().ConfigureAwait(false);
        Dispose(disposing: false);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Performs the asynchronous portion of disposal: stops listening and awaits
    /// all async cleanup before the synchronous component disposal runs.
    /// </summary>
    private async ValueTask DisposeAsyncCore()
    {
        if (_disposed)
            return;

        // Stop transport listening and mailbox polling asynchronously.
        if (_isListening)
        {
            try
            {
                _mailboxManager?.Stop();
                if (_transport != null)
                    await _transport.StopListeningAsync().ConfigureAwait(false);
                _isListening = false;
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(LibEmiddleClient), $"Error stopping listening during async disposal: {ex.Message}");
            }
        }

        // Let the messages already received finish routing before the components they use go away.
        _incomingMessages.Writer.TryComplete();
        if (_incomingMessageRouting != null)
            await _incomingMessageRouting.ConfigureAwait(false);
    }

    /// <summary>
    /// Synchronously releases managed resources (when <paramref name="disposing"/> is
    /// <c>true</c>) and marks the client as disposed.  No async calls are made here.
    /// </summary>
    private void Dispose(bool disposing)
    {
        if (_disposed)
            return;

        if (disposing)
        {
            try
            {
                // Dispose components in reverse order of creation.
                // Async stop was already handled by DisposeAsyncCore (if called via DisposeAsync).
                // When called directly from the synchronous Dispose() path, _isListening may
                // still be true; we deliberately skip the async stop here to avoid blocking.
                _incomingMessages.Writer.TryComplete();
                _mailboxManager?.Dispose();
                _sessionManager?.Dispose();
                _deviceManager?.Dispose();
                _transport?.Dispose();
                _keyManager?.Dispose();

                // Dispose diagnostics system (v2.5)
                if (_diagnostics.IsValueCreated && _diagnostics.Value is IDisposable disposableDiagnostics)
                {
                    disposableDiagnostics.Dispose();
                }
            }
            catch (Exception ex)
            {
                LoggingManager.LogError(nameof(LibEmiddleClient), $"Error during disposal: {ex.Message}");
            }
        }

        _disposed = true;
        LoggingManager.LogInformation(nameof(LibEmiddleClient), "LibEmiddle client disposed");
    }

    /// <summary>
    /// Releases all resources used by the client synchronously.
    /// Prefer <see cref="DisposeAsync"/> when an async context is available to
    /// cleanly stop transport listening without blocking.
    /// </summary>
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Interface for transports that require asynchronous initialization.
/// </summary>
public interface IAsyncInitializable
{
    Task InitializeAsync();
}
