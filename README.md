# LibEmiddle

<div align="center">

[![Build](https://img.shields.io/badge/build-passing-brightgreen?style=for-the-badge)]()
[![Coverage](https://img.shields.io/badge/coverage-90%25-brightgreen?style=for-the-badge)]()
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg?style=for-the-badge)](./LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0%20%7C%2010.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Version](https://img.shields.io/badge/version-2.7.0-blue?style=for-the-badge)]()
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/russellbenzing)

**Secure end-to-end encryption for .NET — modern cryptographic protocols, production-ready**

🔒 **End-to-End Encrypted** • 🔑 **X3DH + Double Ratchet** • 📱 **Multi-Device** • 🏢 **Enterprise-Ready**

[Quick Start](#-quick-start) • [Features](#-core-features) • [Documentation](#-documentation) • [License](#-license)

</div>

---

A comprehensive, production-ready end-to-end encryption library for .NET applications implementing modern cryptographic protocols with a focus on security, privacy, and usability. Now with advanced features including opt-in hybrid post-quantum key exchange, WebRTC transport, message batching, and enterprise-grade monitoring capabilities.

---

## 🚀 Quick Start

```csharp
// Install via NuGet
// dotnet add package LibEmiddle --version 2.7.0

using LibEmiddle.API;
using LibEmiddle.Domain.Enums;

// Configure the client
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.Http,
    ServerEndpoint = "https://your-server.com",
    EnableMultiDevice = true,
    EnableMessageHistory = true
};

// Create and initialize the client
using var client = new LibEmiddleClient(options);
await client.InitializeAsync();

// Start a secure conversation
var chatSession = await client.CreateChatSessionAsync(recipientPublicKey, "user123");
var encryptedMessage = await chatSession.EncryptAsync("Hello, secure world!");
```

---

## ✨ Core Features

### 🔒 Advanced Cryptographic Protocols

- **X3DH Key Exchange** - Extended Triple Diffie-Hellman for secure initial key agreement
- **Double Ratchet Algorithm** - Continuous key rotation for forward secrecy
- **AES-GCM Encryption** - Authenticated encryption with strong integrity guarantees
- **Ed25519 & X25519** - Modern elliptic curve cryptography for digital signatures and key exchange
- **Hybrid Post-Quantum Key Exchange** - Opt-in X25519 + ML-KEM-1024 handshake with Ed25519 + ML-DSA-87 signed prekeys; see [Post-Quantum Cryptography](#-post-quantum-cryptography) for what it does and does not cover
- **Advanced Key Rotation** - Sophisticated key rotation policies and monitoring
- **Replay Attack Protection** - Per-sender message ID deduplication in both chat and group sessions
- **Post-Removal Forward Secrecy** - Group chain key rotated immediately on member removal
- **Out-of-Order Delivery** - Signal `PN` header field lets messages that arrive across a ratchet step still decrypt (v2.7)

### 💬 Communication Patterns

- **One-to-One Messaging** - Secure private conversations with forward secrecy
- **Group Messaging** - Efficient encrypted group chats with advanced member management
- **Multi-Device Support** - Seamless synchronization with encrypted persistent device list
- **Asynchronous Communication** - Robust mailbox system with delivery and read receipts
- **Message Batching** - Efficient bulk messaging with compression support (v2.5)
- **Flexible Transport Layer** - HTTP and InMemory transports (WebRTC planned for v3.0)
- **Out-of-Order Tolerance** - Skipped message keys are retained across DH ratchet steps, so delayed or reordered messages still decrypt

### 🏗️ Architecture Highlights

- **Unified Client API** - Single `LibEmiddleClient` for all operations (`IAsyncDisposable` support)
- **Modular Design** - Pluggable transport, storage, and crypto providers
- **Session Management** - Automatic session persistence and recovery with backup capabilities
- **Structured Exceptions** - `LibEmiddleException` with typed `LibEmiddleErrorCode` for precise error handling
- **Event-Driven** - Real-time message handling with comprehensive events
- **Feature Flags** - Gradual rollout and configuration of new capabilities (v2.5)
- **Enterprise Monitoring** - Built-in diagnostics, plus retry / circuit-breaker / timeout via `ResilienceManager`

> **Note**: connection pooling, session backup, advanced key-rotation scheduling and WebRTC transport
> are present as **API stubs only** — they satisfy their interfaces but perform no
> real work. See [Feature Maturity](#-feature-maturity) before depending on them.

---

## 💬 Individual Chat Sessions

Two clients establish a session with one bundle and one key exchange message:

```csharp
// Bob publishes his key bundle. It is the same bundle on every call and survives restarts.
X3DHPublicBundle bobBundle = await bob.GetPublicKeyBundleAsync();

// Alice opens a session from the bundle and sends Bob the key exchange message.
IChatSession aliceSession = await alice.CreateChatSessionAsync(bobBundle);
MailboxMessage keyExchange = alice.CreateKeyExchangeMessage(aliceSession);

// Bob answers it, which creates the same session on his side.
IChatSession bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);

// Either side can now encrypt; the other decrypts.
EncryptedMessage message = await aliceSession.EncryptAsync("Hello Bob!");
string text = await bob.ProcessChatMessageAsync(message);
```

When the messages travel through the client's transport instead, Bob does not call
`ProcessKeyExchangeMessageAsync` or `ProcessChatMessageAsync` himself: see
[Receiving Messages](#receiving-messages).

Deliver the `EncryptedMessage` exactly as produced: its header is authenticated, so a field
changed on the way makes the message fail to decrypt.

```csharp
// First contact: supply the recipient's full X3DHPublicBundle as UTF-8 JSON bytes.
// The library caches the bundle for future lookups by identity key.
byte[] bundleBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(recipientBundle));
var chatSession = await client.CreateChatSessionAsync(
    bundleBytes,
    recipientUserId: "alice@example.com",
    options: new ChatSessionOptions
    {
        RotationStrategy = KeyRotationStrategy.Aggressive,
        EnableMessageHistory = true
    });

// Subsequent contacts: a bare 32-byte identity key is sufficient
// (the bundle is looked up from the local cache).
var chatSession = await client.CreateChatSessionAsync(
    recipientPublicKey,   // 32-byte Ed25519 identity key
    recipientUserId: "alice@example.com",
    options: new ChatSessionOptions { RotationStrategy = KeyRotationStrategy.Standard });

// Send encrypted messages
var encryptedMessage = await chatSession.EncryptAsync("Hello Alice!");

// Receive and decrypt messages
var decryptedMessage = await chatSession.DecryptAsync(incomingEncryptedMessage);
Console.WriteLine($"Received: {decryptedMessage}");

// Send message directly by recipient key (creates session if needed)
var directMessage = await client.SendChatMessageAsync(
    recipientPublicKey,
    "Direct message without explicit session creation");

// Handle incoming messages with events
chatSession.MessageReceived += (sender, args) =>
{
    Console.WriteLine($"New message: {args.DecryptedContent}");
};
```

---

## 🚀 Multi-Device Management

```csharp
// Enable multi-device support in client options
var options = new LibEmiddleClientOptions
{
    EnableMultiDevice = true,
    MaxLinkedDevices = 5
};

using var client = new LibEmiddleClient(options);
await client.InitializeAsync();

// Link a new device
var linkMessage = client.CreateDeviceLinkMessage(newDevicePublicKey);

// Process device link on the new device
var success = await client.ProcessDeviceLinkMessageAsync(linkMessage);

// Synchronize data across devices
var syncData = Encoding.UTF8.GetBytes("Session data to sync");
var syncMessages = client.CreateSyncMessages(syncData);

// Send sync messages to all linked devices
foreach (var (deviceId, message) in syncMessages)
{
    await client.SendToDeviceAsync(deviceId, message);
}

// Revoke a compromised device
await client.RevokeDeviceAsync(compromisedDevicePublicKey, "Device lost");
```

---

## 🔐 Enhanced Group Messaging

```csharp
// Create a new group
var groupSession = await client.CreateGroupAsync(
    groupId: "team-secure-chat",
    groupName: "Development Team",
    options: new GroupSessionOptions
    {
        RotationStrategy = KeyRotationStrategy.Standard,
        MaxMembers = 50
    });

// Add members to the group
await groupSession.AddMemberAsync(member1PublicKey, MemberRole.Admin);
await groupSession.AddMemberAsync(member2PublicKey, MemberRole.Member);

// Send encrypted group messages
var encryptedGroupMessage = await client.SendGroupMessageAsync(
    "team-secure-chat",
    "Confidential team discussion");

// Join an existing group using distribution message
var joinedGroup = await client.JoinGroupAsync(distributionMessage);

// Handle group events
groupSession.MemberAdded += (sender, args) =>
{
    Console.WriteLine($"Member {args.MemberPublicKey} joined the group");
};

groupSession.MessageReceived += (sender, args) =>
{
    Console.WriteLine($"Group message: {args.DecryptedContent}");
};

// Rotate group keys (admin only)
await groupSession.RotateKeysAsync();

// Leave the group
await client.LeaveGroupAsync("team-secure-chat");
```

---

## 📬 Mailbox Transport System

LibEmiddle uses a flexible **mailbox transport system** for asynchronous encrypted message delivery. The transport layer handles message routing while encryption is managed by the Double Ratchet protocol.

### Transport Types

#### InMemory Transport (Testing & Development)

```csharp
// Perfect for testing and local development
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.InMemory
};

using var client = new LibEmiddleClient(options);
await client.InitializeAsync();
```

#### HTTP Transport (Production)

```csharp
// Production-ready HTTP REST API transport
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.Http,
    ServerEndpoint = "https://messaging-server.example.com/api",
    NetworkTimeoutMs = 30000,
    EnableStrictCertificateValidation = true,

    CustomHeaders = new Dictionary<string, string>
    {
        ["Authorization"] = "Bearer your-jwt-token"
    }
};

using var client = new LibEmiddleClient(options);
await client.InitializeAsync();
```

### Receiving Messages

```csharp
// A peer opened a session with us: its key exchange message arrived and was answered.
// Subscribe here to receive what the peer sends. This handler completes before the peer's
// first message is processed, so nothing is missed.
client.ChatSessionEstablished += (sender, established) =>
{
    established.Session.MessageReceived += (session, message) =>
    {
        Console.WriteLine($"From: {Convert.ToBase64String(message.SenderKey)[..8]}...");
        Console.WriteLine($"Message: {message.Message}");
    };
};

// Every message that arrives, still encrypted (for bookkeeping such as read receipts).
// Messages are decrypted and routed to their session automatically; do not decrypt them here.
client.MessageReceived += async (sender, args) =>
{
    await client.MarkMessageAsReadAsync(args.Message.Id);
};

// Start listening (default 5 second polling interval)
await client.StartListeningAsync();

// For low-latency applications, use shorter polling
await client.StartListeningAsync(pollingInterval: 1000); // 1 second

// Stop listening when done
await client.StopListeningAsync();
```

### Sending Messages

```csharp
// Send a message (automatically encrypted with Double Ratchet)
await client.SendChatMessageAsync(recipientPublicKey, "Hello!");

// Or use ChatSession for more control (requires bundle cached or pass bundleBytes on first use)
var session = await client.CreateChatSessionAsync(recipientPublicKey, "user@example.com");
await client.SendChatMessageAsync(recipientPublicKey, "Secure message");
```

### Architecture Overview

```
Application → LibEmiddleClient → ChatSession → MailboxManager (encrypts)
    → IMailboxTransport → HttpMailboxTransport → Server
```

**Key Point**: Only `MailboxManager` handles encryption/decryption. Transport layers work with already-encrypted messages.

For a complete guide, see [Mailbox Transport Guide](Documentation/Mailbox-Transport-Guide.md) and [Message Flow Diagram](Documentation/Message-Flow-Sequence.md).

---

## 🔒 Advanced Configuration

```csharp
// Comprehensive client configuration
var options = new LibEmiddleClientOptions
{
    // Storage configuration
    IdentityKeyPath = "keys/identity.key",
    SessionStoragePath = "data/sessions",
    KeyStoragePath = "data/keys",

    // Transport settings
    TransportType = TransportType.Http,
    ServerEndpoint = "https://api.example.com",
    NetworkTimeoutMs = 30000,

    // Security policies
    SecurityPolicy = new SecurityPolicyOptions
    {
        RequirePerfectForwardSecrecy = true,
        RequireMessageAuthentication = true,
        MinimumProtocolVersion = "2.0",
        AllowInsecureConnections = false
    },

    // Key management
    DefaultRotationStrategy = KeyRotationStrategy.Aggressive,
    MaxOneTimePreKeys = 100,
    MaxSkippedMessageKeys = 1000,
    EnableAutomaticKeyRotation = true,

    // Multi-device support
    EnableMultiDevice = true,
    MaxLinkedDevices = 10,

    // Performance and reliability
    EnableMessageHistory = true,
    MaxMessageHistoryPerSession = 1000,
    EnableSecureMemory = true,
    EnableSessionPersistence = true,

    // Retry configuration
    RetryOptions = new RetryOptions
    {
        MaxRetries = 3,
        BaseDelayMs = 1000,
        MaxDelayMs = 30000,
        BackoffMultiplier = 2.0
    }
};

using var client = new LibEmiddleClient(options);
```

---

## 🔍 Session Management

```csharp
// Get all active sessions
var activeSessions = await client.GetActiveSessionsAsync();

// Get specific session by ID
var session = await client.GetSessionAsync(sessionId);

// Get chat sessions with a specific user
var userSessions = await client.GetChatSessionsAsync(userPublicKey);

// Session lifecycle management
await session.ActivateAsync();
await session.SuspendAsync("Temporary suspension");
await session.ResumeAsync();
await session.TerminateAsync();

// Session persistence and recovery
await client.SaveSessionAsync(session);
var recoveredSession = await client.LoadSessionAsync(sessionId);

// Session metadata and history
session.Metadata["custom_field"] = "value";
var messageHistory = session.GetMessageHistory();

// Session events
session.StateChanged += (sender, args) =>
{
    Console.WriteLine($"Session {args.SessionId} state changed to {args.NewState}");
};
```

---

## 🆕 Advanced Features

### 📦 Message Batching

```csharp
// Enable message batching for improved throughput
var options = new LibEmiddleClientOptions
{
    FeatureFlags = new FeatureFlags
    {
        EnableMessageBatching = true
    },
    BatchingOptions = new BatchingOptions
    {
        MaxBatchSize = 50,
        BatchTimeoutMs = 1000,
        CompressionLevel = CompressionLevel.Balanced
    }
};

// Messages are automatically batched and compressed
await client.SendChatMessageAsync(recipientKey, "Message 1");
await client.SendChatMessageAsync(recipientKey, "Message 2");
await client.SendChatMessageAsync(recipientKey, "Message 3");
// All three messages sent in a single compressed batch
```

### 🔐 Post-Quantum Cryptography

```csharp
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.Http,
    ServerEndpoint = "https://your-server.com",
    KeyExchangeMode = KeyExchangeMode.Hybrid
};

// Throws LibEmiddleException (UnsupportedConfiguration) if this platform cannot
// provide ML-KEM and ML-DSA. It never silently falls back to classical.
using var client = new LibEmiddleClient(options);
```

In hybrid mode a 1:1 session key is derived from X25519 **and** ML-KEM-1024 together, the
prekeys are signed with Ed25519 **and** ML-DSA-87, and keys are derived with HKDF-SHA-512.
Traffic recorded today stays confidential unless both X25519 and ML-KEM-1024 are broken.

What to know before turning it on:

- **It is opt-in.** The default is `KeyExchangeMode.Classical`, which is unchanged on the wire.
- **Hybrid clients only talk to hybrid clients.** There is no negotiation and no fallback,
  so a session cannot be downgraded. Move a deployment to hybrid mode together.
- **It needs operating system support**: a recent Windows 11 or Windows Server 2025 build,
  or OpenSSL 3.5 or later.
- **Compare `X3DHPublicBundle.ComputeIdentityFingerprint()` out of band.** In hybrid mode a
  peer's identity is two keys; the fingerprint covers both.
- **It is not complete post-quantum protection.** Group, device and transport signatures are
  still Ed25519, and the party starting a session is authenticated by X25519 only.

[Cryptographic-Inventory.md](Documentation/Cryptographic-Inventory.md) lists every
algorithm in use, what remains quantum-vulnerable, and the reasoning behind the design.

### 📊 Enterprise Monitoring & Diagnostics

```csharp
// Enable comprehensive monitoring and diagnostics
var options = new LibEmiddleClientOptions
{
    FeatureFlags = new FeatureFlags
    {
        EnableDiagnostics = true,
        EnableResilienceManager = true
    },
    ResilienceOptions = new ResilienceOptions
    {
        RetryPolicy = RetryPolicy.ExponentialBackoff,
        HealthCheckIntervalMs = 30000,
        EnableFailover = true
    }
};

using var client = new LibEmiddleClient(options);

// Access diagnostics information
var diagnostics = client.GetDiagnostics();
Console.WriteLine($"Active Sessions: {diagnostics.ActiveSessions}");
Console.WriteLine($"Messages Sent: {diagnostics.MessagesSent}");
Console.WriteLine($"Network Quality: {diagnostics.NetworkQuality}");

// Monitor resilience events
client.ResilienceManager.ConnectionRestored += (sender, args) =>
{
    Console.WriteLine($"Connection restored after {args.DowntimeMs}ms");
};
```

### 🏊‍♂️ Connection Pooling

```csharp
// Configure connection pooling for high-throughput scenarios
var options = new LibEmiddleClientOptions
{
    ConnectionPoolOptions = new ConnectionPoolOptions
    {
        MinPoolSize = 5,
        MaxPoolSize = 20,
        ConnectionTimeoutMs = 30000,
        IdleTimeoutMs = 300000,
        EnableLoadBalancing = true
    }
};

// Connections are automatically managed and reused
using var client = new LibEmiddleClient(options);
```

### 🔄 Advanced Key Rotation

```csharp
// Configure sophisticated key rotation policies
var rotationPolicy = new KeyRotationPolicy
{
    Strategy = KeyRotationStrategy.Adaptive,
    TimeBasedRotationIntervalHours = 24,
    MessageCountThreshold = 10000,
    RiskBasedRotation = true,
    BackupKeyCount = 3
};

await client.SetAdvancedKeyRotationPolicyAsync(sessionId, rotationPolicy);

// Monitor key rotation events
client.KeyRotated += (sender, args) =>
{
    Console.WriteLine($"Keys rotated for session {args.SessionId}: {args.RotationReason}");
};
```

---

## 🛡️ Security Features

### Forward Secrecy & Post-Compromise Security

- **Symmetric Ratchet** - Every message key is derived, used once, then zeroed; used keys are never persisted
- **DH Ratchet** - A new Diffie-Hellman ratchet step runs on receipt of a peer's new ratchet key, giving post-compromise recovery
- **Perfect Forward Secrecy** - Past messages remain secure even if current keys are compromised
- **Post-Removal Forward Secrecy** - Group chain keys rotate immediately when a member is removed

> **On `KeyRotationStrategy.Standard`** (changed in v2.7): the DH ratchet advances only in response to
> a peer's new ratchet key, per the Signal specification. Earlier versions also rotated the sender's
> ratchet key every 20 messages; because a DH ratchet step is only valid once the peer holds the new
> public key, that could diverge both sides' DH inputs and permanently break a session where both
> parties were actively sending. Forward secrecy within a chain comes from the symmetric ratchet and
> is unaffected. `KeyRotationStrategy.AfterEveryMessage` is unchanged.

### Authentication & Integrity

- **Message Authentication** - AES-256-GCM authenticates every message body
- **Replay Protection** - 500-entry FIFO deduplication in chat sessions, per-sender message IDs in groups
- **Tampering Detection** - Immediate detection of ciphertext modification
- **Key Validation** - X25519 public keys are checked against the full libsodium small-order point blacklist

### Memory Security

- **Secure Memory Handling** - Key material is pinned and zeroed via `sodium_memzero`, including superseded root keys, chain keys, retired ratchet private keys, and evicted skipped-message keys
- **Key Derivation** - HKDF for protocol keys; Argon2id (memory-hard, 64 MB, per-key random salt) for password-based keys
- **Constant-Time Operations** - Protection against timing attacks

---

## 🧪 Feature Maturity

Not every type in the public surface is backed by a real implementation. This table is the
authoritative list — treat anything marked **Stub** as unavailable.

| Area | Status | Notes |
|------|--------|-------|
| X3DH + Double Ratchet | ✅ Production | Signal-compliant key agreement and ratcheting |
| AES-256-GCM / Ed25519 / X25519 | ✅ Production | All via libsodium |
| Chat & group sessions | ✅ Production | Replay protection, forward secrecy, member management |
| Multi-device linking & sync | ✅ Production | Encrypted persistent device list |
| Session persistence | ✅ Production | Argon2id-derived keys, atomic writes |
| HTTP / InMemory transport | ✅ Production | |
| Resilience (retry, circuit breaker, timeout) | ✅ Production | `ResilienceManager` |
| Hybrid post-quantum key exchange | ✅ Opt-in | X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87 prekey signatures, HKDF-SHA-512, for 1:1 sessions. Needs OS support for ML-KEM/ML-DSA. Group, device and transport signatures remain Ed25519 — see [Cryptographic-Inventory.md](Documentation/Cryptographic-Inventory.md) |
| **WebRTC transport** | ⚠️ **Stub** | Echoes sent bytes back as received |
| **Session backup manager** | ⚠️ **Stub** | Returns hardcoded checksums; writes nothing to disk |
| **Connection pool** | ⚠️ **Stub** | Returns a connection that echoes sends as receives |
| **Advanced key rotation scheduling** | ⚠️ **Stub** | `Task.Delay` then a synthetic result; no keys are rotated |

All stubs are targeted for real implementations in a future major release.

---

## ⬆️ Upgrading to 3.0.0

**A 3.0 client and a 2.x client cannot exchange 1:1 messages.** Upgrade both ends of a
conversation, and all of a user's linked devices, together.

**Wire format — message headers are authenticated.** Every field of a 1:1 message's header is
now bound to its ciphertext. In 2.x the header was unauthenticated, and one altered message
could permanently break a session. A 2.x peer is refused with a stated reason: its key bundles
fail validation and its key exchange messages are ignored with a logged warning. Sessions saved
by 2.x still load and work once both peers run 3.0; messages in transit during the upgrade
cannot be read.

**Do not modify an `EncryptedMessage` after encrypting it.** `SessionId`, `SenderDHKey`,
`SenderMessageNumber`, `PreviousChainLength`, `Timestamp` and `MessageId` are authenticated. If
your transport or application re-stamps a timestamp or assigns its own message ID, the message
will be rejected.

**Key bundles — publish once.** `GetPublicKeyBundleAsync()` now returns the client's one current
bundle, kept across restarts, instead of creating a new one per call. It is replaced
automatically after 6 days, and a replaced bundle is still answered until 14 days after it was
created. A recipient answers a handshake with `ProcessKeyExchangeMessageAsync()`; the initiator
produces the message to send with the new `CreateKeyExchangeMessage(session)`. See
[Individual Chat Sessions](#-individual-chat-sessions).

**Receiving — key exchanges are answered for you.** A key exchange message that arrives through
the transport now creates the session and raises `ChatSessionEstablished`. An application that
answers key exchanges itself in its `MessageReceived` handler keeps working; the session is not
created twice.

**Clocks.** A message timestamped more than 5 minutes ahead of the receiver's clock is rejected
(it was one hour).

**API.** `PostQuantumAlgorithm` members use the FIPS names (`MlKem1024`, `MlDsa87`, ...).
`PostQuantumCryptoStub`, `PostQuantumCryptoFactory.CreateWithCustomAlgorithms` and the two
key-exchange properties on `SecurityPolicyOptions` are removed. `ILibEmiddleClient` gained
`CreateKeyExchangeMessage`. `SecurityPolicy.MinimumProtocolVersion` defaults to `"3.0"`. The
full list is in [CHANGELOG.md](CHANGELOG.md).

---

## ⬆️ Upgrading to 2.7.0

**Breaking — password-protected key storage.** `StoreKeyAsync()` / `RetrieveKeyAsync()` now derive
their encryption key with a fresh random Argon2id salt per stored key instead of a fixed
application-wide salt. The stored blob layout changed from `nonce‖ciphertext` to
`salt‖nonce‖ciphertext`, so **password-protected keys written by 2.6.x and earlier cannot be read by
2.7.0**. Re-store any affected keys before upgrading, or keep a 2.6.x reader available to migrate
them. Keys stored without a password are unaffected, as are session files and device lists.

**Behavioral — `KeyRotationStrategy.Standard`.** No longer performs a send-count-based DH ratchet
rotation; see [Forward Secrecy & Post-Compromise Security](#forward-secrecy--post-compromise-security).
No API change and no action required.

**Wire format — additive and backward compatible.** `EncryptedMessage` gained
`PreviousChainLength` (the Signal `PN` header field). It defaults to `0` when absent, so 2.7.0 reads
messages from older peers. Older peers ignore the field. Out-of-order delivery across a ratchet step
only recovers when *both* sides run 2.7.0+.

---

## 📦 Installation

### NuGet Package

```bash
dotnet add package LibEmiddle --version 2.7.0
```

### Package Manager Console

```powershell
Install-Package LibEmiddle -Version 2.7.0
```

### Requirements

- .NET 8.0 or .NET 10.0 (both LTS)
- Windows, Linux, or macOS
- libsodium native library (included in package)

---

## 🔮 Future Roadmap

### Planned Features

#### WebRTC Transport (Under Development)

Direct peer-to-peer encrypted communication using WebRTC data channels:

- Low-latency P2P messaging without server intermediaries
- NAT traversal with ICE/STUN/TURN support
- Adaptive bitrate based on network conditions
- Network quality monitoring and automatic fallback

**Status**: API stub only — `WebRTCTransportStub` echoes sent bytes back as received bytes. Not functional.

**Target**: v3.0 release

```csharp
// Future API (not yet functional)
var webRtcOptions = new LibEmiddleClientOptions
{
    TransportType = TransportType.WebRTC,
    WebRTCOptions = new WebRTCOptions
    {
        ICEServers = new[] { "stun:stun.l.google.com:19302" },
        EnableAdaptiveBitrate = true
    }
};
```

#### Other Planned Enhancements

- Real-time presence indicators
- Message search and indexing
- Advanced group permissions and roles
- Cross-platform push notifications
- Server-side message filtering
- WebSocket transport with server push (alternative to polling)

---

## 📄 License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.

⚠️ **Important**: If you modify this software and provide it as a service over a network (e.g., SaaS), you must make the complete source code of your modified version available to all users.

See [LICENSE](LICENSE) file for details or visit https://www.gnu.org/licenses/agpl-3.0.html

---

## 🤝 Contributing

We welcome contributions! Please see our [contributing guidelines](CONTRIBUTING.md) and:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. If you changed shipped code, raise the version and add a changelog section
   (see [VERSIONING.md](VERSIONING.md); CI checks it)
6. Submit a pull request

---

## 📚 Documentation

The [Documentation/](Documentation/) folder contains comprehensive technical documentation including:

- **Mailbox Transport Guide**: Complete guide to the mailbox transport system ([Mailbox-Transport-Guide.md](Documentation/Mailbox-Transport-Guide.md))
- **Message Flow Diagrams**: Mermaid sequence diagrams showing complete message flow ([Message-Flow-Sequence.md](Documentation/Message-Flow-Sequence.md))
- **Architecture Diagrams**: Full system architecture and component interactions
- **Sequence Diagrams**: Detailed protocol flows for all major operations
  - 1-to-1 Chat establishment and messaging
  - Group Chat creation and management
  - Device linking and revocation processes
  - Advanced key rotation workflows
  - Hybrid post-quantum key exchange ([PostQuantum-KeyExchange.md](Documentation/PostQuantum-KeyExchange.md))
- **Cryptographic Inventory**: Every algorithm in use and its post-quantum status ([Cryptographic-Inventory.md](Documentation/Cryptographic-Inventory.md))
  - Message batching and compression flows
- **Technical Specifications**: In-depth coverage of cryptographic protocols and security features

---

## 👤 About the Author

Built by **Russell Benzing**. Reach out at [me@russellbenzing.com](mailto:me@russellbenzing.com).

---

## 💬 Support

- **Issues**: [GitHub Issues](https://github.com/rbenzing/LibEmiddle/issues)
- **Security**: For security concerns, email Russell Benzing at [me@russellbenzing.com](mailto:me@russellbenzing.com)
- **Documentation**: See [Documentation/](Documentation/) folder for detailed technical documentation and sequence diagrams

If LibEmiddle is useful to you, you can support the work:

<div align="center">

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/russellbenzing)

</div>

---

## 🔗 References

- [libsodium Library](https://doc.libsodium.org/)
- [Signal Protocol Specifications](https://signal.org/docs/)
- [The X3DH Key Agreement Protocol](https://signal.org/docs/specifications/x3dh/)
- [The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
- [NIST Recommendations for Key Management](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)
- [RFC 7748 - Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748)
