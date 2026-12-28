# LibEmiddle

<div align="center">

[![Build](https://img.shields.io/github/actions/workflow/status/rbenzing/LibEmiddle/dotnet.yml?branch=main&style=for-the-badge&label=build)](https://github.com/rbenzing/LibEmiddle/actions/workflows/dotnet.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg?style=for-the-badge)](./LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0%20%7C%2010.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Version](https://img.shields.io/badge/version-3.1.4-blue?style=for-the-badge)](CHANGELOG.md)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/russellbenzing)

**Secure end-to-end encryption for .NET — modern cryptographic protocols, production-ready**

🔒 **End-to-End Encrypted** • 🔑 **X3DH + Double Ratchet** • 📱 **Multi-Device** • 🏢 **Enterprise-Ready**

[Quick Start](#-quick-start) • [Features](#-core-features) • [Feature Maturity](#-feature-maturity) • [Documentation](#-documentation) • [License](#-license)

</div>

---

An end-to-end encryption library for .NET that implements X3DH key agreement and the Double
Ratchet over libsodium, with an opt-in hybrid post-quantum handshake, group messaging and
multi-device linking.

Parts of the public API are not implemented yet, and the client applies only some of its
options. [Feature Maturity](#-feature-maturity) is the authoritative list; read it before
depending on anything beyond session encryption.

---

## 🚀 Quick Start

```csharp
// See Installation below for how to get the package.
using LibEmiddle.Abstractions;
using LibEmiddle.API;
using LibEmiddle.Domain;
using LibEmiddle.Domain.Enums;

var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.Http,
    ServerEndpoint = "https://your-server.com"
};

await using var client = new LibEmiddleClient(options);
await client.InitializeAsync();

// Open a session from the recipient's published key bundle and encrypt a message.
IChatSession session = await client.CreateChatSessionAsync(recipientBundle);
EncryptedMessage? encrypted = await session.EncryptAsync("Hello, secure world!");
```

[Individual Chat Sessions](#-individual-chat-sessions) shows both sides of a conversation.

---

## ✨ Core Features

### 🔒 Cryptographic Protocols

- **X3DH Key Exchange** - Extended Triple Diffie-Hellman for secure initial key agreement
- **Double Ratchet Algorithm** - Continuous key rotation for forward secrecy
- **AES-256-GCM Encryption** - Authenticated encryption of every message, including its header
- **Ed25519 & X25519** - Modern elliptic curve cryptography for digital signatures and key exchange
- **Hybrid Post-Quantum Key Exchange** - Opt-in X25519 + ML-KEM-1024 handshake with Ed25519 + ML-DSA-87 signed prekeys; see [Post-Quantum Cryptography](#-post-quantum-cryptography) for what it does and does not cover
- **Replay Attack Protection** - Per-sender message ID deduplication in both chat and group sessions
- **Post-Removal Forward Secrecy** - Group chain key rotated immediately on member removal
- **Out-of-Order Delivery** - Skipped message keys are retained across DH ratchet steps, and the Signal `PN` header field lets messages that arrive across a ratchet step still decrypt

### 💬 Communication Patterns

- **One-to-One Messaging** - Private conversations with forward secrecy and post-compromise recovery
- **Group Messaging** - Sender-key group encryption with member management
- **Multi-Device Support** - Device linking, sync messages and revocation, with an encrypted persistent device list
- **Mailbox Transports** - HTTP and in-memory transports, or your own `IMailboxTransport`
- **Automatic Receiving** - Key exchanges that arrive through the transport are answered and chat messages are routed to their session, in arrival order

### 🏗️ Architecture Highlights

- **Unified Client API** - Single `LibEmiddleClient` for all operations (`IAsyncDisposable`)
- **Pluggable Transport** - Supply your own `IMailboxTransport` through `CustomTransport`
- **Session Persistence** - Sessions are saved encrypted and restored across restarts
- **Structured Exceptions** - `LibEmiddleException` with typed `LibEmiddleErrorCode` for precise error handling
- **Events** - `ChatSessionEstablished`, `MessageReceived` and per-session `StateChanged`
- **Diagnostics** - Health metrics, health checks and an event log through `client.Diagnostics`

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
IChatSession? bobSession = await bob.ProcessKeyExchangeMessageAsync(keyExchange);

// Either side can now encrypt; the other decrypts.
EncryptedMessage? message = await aliceSession.EncryptAsync("Hello Bob!");
string? text = await bob.ProcessChatMessageAsync(message!);
```

When the messages travel through the client's transport instead, Bob does not call
`ProcessKeyExchangeMessageAsync` or `ProcessChatMessageAsync` himself: see
[Receiving Messages](#receiving-messages).

Deliver the `EncryptedMessage` exactly as produced: its header is authenticated, so a field
changed on the way makes the message fail to decrypt.

```csharp
// Session options are set when the session is created.
IChatSession session = await client.CreateChatSessionAsync(
    recipientBundle,
    recipientUserId: "alice@example.com",
    options: new ChatSessionOptions
    {
        RotationStrategy = KeyRotationStrategy.Standard,
        TrackMessageHistory = true
    });

// Encrypt and decrypt with the session directly.
EncryptedMessage? outgoing = await session.EncryptAsync("Hello Alice!");
string? incomingText = await session.DecryptAsync(incomingEncryptedMessage);

// Raised for each message the client routes to this session from its transport.
session.MessageReceived += (sender, args) =>
{
    Console.WriteLine($"New message: {args.Message}");
};

// What this session has sent and received, if history tracking is on.
IReadOnlyCollection<MessageRecord> history = session.GetMessageHistory(limit: 50);
```

`CreateChatSessionAsync` also accepts the recipient's 32-byte Ed25519 identity key in place of
a bundle. It then uses the bundle cached from an earlier session with that recipient, or
fetches one from the transport if the transport implements `IKeyBundleTransport`. Neither
built-in transport does, so with them the first session needs the bundle itself.

---

## 🚀 Multi-Device Management

```csharp
// On the main device: register the new device, then create a link message for it.
mainDevice.DeviceManager.AddLinkedDevice(newDevicePublicKey);
EncryptedMessage linkMessage = mainDevice.CreateDeviceLinkMessage(newDevicePublicKey);

// On the new device: accept the link only from the main device you expect.
bool linked = newDevice.ProcessDeviceLinkMessage(linkMessage, mainDevicePublicKey);

// Send data to every linked device.
byte[] syncData = Encoding.UTF8.GetBytes("Session data to sync");
foreach (var (deviceId, syncMessage) in mainDevice.CreateSyncMessages(syncData))
{
    await mainDevice.SendToDeviceAsync(deviceId, syncMessage);
}

// Revoke a lost device. Deliver the signed revocation to your other devices, which apply
// it with DeviceManager.ProcessDeviceRevocationMessage.
DeviceRevocationMessage revocation =
    mainDevice.DeviceManager.CreateDeviceRevocationMessage(lostDevicePublicKey, "Device lost");
```

---

## 🔐 Group Messaging

Each member encrypts with their own sender key, which the other members learn from a signed
distribution message.

```csharp
// Alice creates the group and adds Bob.
IGroupSession aliceGroup = await alice.CreateGroupAsync(
    groupId: "team-secure-chat",
    groupName: "Development Team",
    options: new GroupSessionOptions
    {
        RotationStrategy = KeyRotationStrategy.Standard,
        MaxGroupSize = 50
    });
await aliceGroup.AddMemberAsync(bob.IdentityPublicKey);

// Bob joins with Alice's distribution message, and gives Alice his own.
IGroupSession bobGroup = await bob.JoinGroupAsync(aliceGroup.CreateDistributionMessage());
aliceGroup.ProcessDistributionMessage(bobGroup.CreateDistributionMessage());

// Alice encrypts for the group; Bob decrypts.
EncryptedGroupMessage? groupMessage =
    await alice.SendGroupMessageAsync("team-secure-chat", "Confidential team discussion");
string? groupText = await bob.ProcessGroupMessageAsync(groupMessage!);

// Administration
await aliceGroup.ChangeMemberRoleAsync(bob.IdentityPublicKey, MemberRole.Admin);
await aliceGroup.RotateKeyAsync();
await bob.LeaveGroupAsync("team-secure-chat");
```

With more than two members, every member processes every other member's distribution message.
Delivering distribution messages and group messages between members is the application's job:
`SendGroupMessageAsync` encrypts and returns the message, and group messages that arrive
through the client's transport are not routed. Pass them to `ProcessGroupMessageAsync`.

---

## 📬 Mailbox Transport System

A mailbox transport carries already-encrypted messages between clients. It never sees
plaintext or keys.

### Transport Types

#### InMemory Transport (Testing & Development)

```csharp
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.InMemory
};

await using var client = new LibEmiddleClient(options);
await client.InitializeAsync();
```

#### HTTP Transport

```csharp
var options = new LibEmiddleClientOptions
{
    TransportType = TransportType.Http,
    ServerEndpoint = "https://messaging-server.example.com/api"
};

await using var client = new LibEmiddleClient(options);
await client.InitializeAsync();
```

The client builds this transport with a default `HttpClient`. To set request headers (such as
`Authorization`), timeouts or certificate handling, build the transport yourself and pass it
in. Keep the reference: you also send through it.

```csharp
var httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
httpClient.DefaultRequestHeaders.Authorization =
    new AuthenticationHeaderValue("Bearer", "your-jwt-token");

var transport = new HttpMailboxTransport(
    new CryptoProvider(), httpClient, "https://messaging-server.example.com/api");

var options = new LibEmiddleClientOptions { CustomTransport = transport };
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

The client does not put chat messages on the transport. `SendChatMessageAsync` and
`IChatSession.EncryptAsync` encrypt and return the message; sending it is the application's
job, through the same transport the client was given:

```csharp
IChatSession session = await client.CreateChatSessionAsync(recipientBundle);

// A new session: the recipient needs the key exchange message first.
await transport.SendMessageAsync(client.CreateKeyExchangeMessage(session));

// Then each message, unchanged.
EncryptedMessage? encrypted = await session.EncryptAsync("Hello!");
await transport.SendMessageAsync(
    new MailboxMessage(recipientBundle.IdentityKey!, client.IdentityPublicKey, encrypted!)
    {
        Type = MessageType.Chat
    });
```

`IChatSession.SendMessageAsync` is not implemented and throws `NotSupportedException`.

### Architecture Overview

```
Send:     application → IChatSession.EncryptAsync → EncryptedMessage
              → MailboxMessage → IMailboxTransport.SendMessageAsync → server

Receive:  server → IMailboxTransport → LibEmiddleClient (routes in arrival order)
              → key exchange: session created, ChatSessionEstablished raised
              → chat message: decrypted by its session, MessageReceived raised
```

For a complete guide, see [Mailbox Transport Guide](Documentation/Mailbox-Transport-Guide.md) and [Message Flow Diagram](Documentation/Message-Flow-Sequence.md).

---

## 🔒 Configuration

```csharp
var options = new LibEmiddleClientOptions
{
    // Names this client's identity in the key store. It is a label, not a file location:
    // use a different value for each identity kept on the same machine.
    IdentityKeyPath = "alice",

    // Where session files are written. Left unset, the default per-user data directory.
    SessionStoragePath = "data/sessions",

    // Transport: a built-in one, or your own through CustomTransport.
    TransportType = TransportType.Http,
    ServerEndpoint = "https://api.example.com",

    // Classical (default) or Hybrid. See Post-Quantum Cryptography.
    KeyExchangeMode = KeyExchangeMode.Classical,

    // The oldest protocol version a peer may speak. "3.0" is the default.
    SecurityPolicy = new SecurityPolicyOptions { MinimumProtocolVersion = "3.0" }
};

await using var client = new LibEmiddleClient(options);
```

> ⚠️ **These, with `CustomTransport`, are the only options the client applies in this
> version.** Every other property of `LibEmiddleClientOptions` is accepted and has no effect.
> That includes `CustomHeaders`, `NetworkTimeoutMs`, `EnableStrictCertificateValidation`,
> `SecurityPolicy.AllowInsecureConnections`, `EnableSessionPersistence`,
> `MaxSkippedMessageKeys`, `MaxOneTimePreKeys`, `RetryOptions`, `RateLimitOptions`,
> `BatchingOptions`, `ResilienceOptions`, `ConnectionPoolOptions` and `WebRTCOptions`. Do not
> rely on them: an `http://` endpoint is not refused, and sessions are always persisted.
>
> `TransportType.WebSocket` uses the HTTP transport. `TransportType.WebRTC` gives the
> in-memory transport, which delivers nothing beyond the current process.

Per-session behaviour is set on `ChatSessionOptions` and `GroupSessionOptions` when a session
is created, and those are applied.

---

## 🔍 Session Management

```csharp
// Sessions are saved as they change and restored on the next start.
string?[] sessionIds = await client.ListSessionsAsync();
ISession? info = await client.GetSessionInfoAsync(sessionId);
IChatSession chat = await client.GetChatSessionAsync(sessionId);

// Session events
chat.StateChanged += (sender, args) =>
{
    Console.WriteLine($"Session went from {args.PreviousState} to {args.NewState}");
};

// Lifecycle
await chat.SuspendAsync("Temporary suspension");
await chat.ActivateAsync();
await chat.TerminateAsync();

// History
IReadOnlyCollection<MessageRecord>? messages = await client.GetChatMessageHistoryAsync(sessionId, limit: 50);
int cleared = await client.ClearChatMessageHistoryAsync(sessionId);

// Remove the session and its stored state
await client.DeleteSessionAsync(sessionId);
```

---

## 🆕 Advanced Features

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
await using var client = new LibEmiddleClient(options);
```

In hybrid mode a 1:1 session key is derived from X25519 **and** ML-KEM-1024 together, the
prekeys are signed with Ed25519 **and** ML-DSA-87, and keys are derived with HKDF-SHA-512.
Traffic recorded today stays confidential unless both X25519 and ML-KEM-1024 are broken.

What to know before turning it on:

- **It is opt-in.** The default is `KeyExchangeMode.Classical`.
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

### 📊 Diagnostics

```csharp
ILibEmiddleDiagnostics diagnostics = client.Diagnostics!;

// A report runs every health check and records each result.
DiagnosticReport report = await diagnostics.GenerateDiagnosticReportAsync();
Console.WriteLine($"LibEmiddle {report.ClientVersion}");
foreach (HealthCheckSummary check in report.HealthChecks)
{
    Console.WriteLine($"{check.Name}: {check.Status} - {check.Description}");
}

// Raised as soon as a critical event is recorded.
diagnostics.CriticalEventDetected += (sender, diagnosticEvent) =>
{
    Console.WriteLine($"{diagnosticEvent.Component}: {diagnosticEvent.Message}");
};
```

The network health check opens a TCP connection to the configured `ServerEndpoint` and
contacts nothing else. Without an endpoint there is no network check.

---

## 🛡️ Security Features

### Forward Secrecy & Post-Compromise Security

- **Symmetric Ratchet** - Every message key is derived, used once, then zeroed; used keys are never persisted
- **DH Ratchet** - A new Diffie-Hellman ratchet step runs on receipt of a peer's new ratchet key, giving post-compromise recovery
- **Perfect Forward Secrecy** - Past messages remain secure even if current keys are compromised
- **One-Time Prekeys** - A one-time prekey's private key is destroyed when a handshake uses it
- **Post-Removal Forward Secrecy** - Group chain keys rotate immediately when a member is removed

> **On `KeyRotationStrategy.Standard`** (changed in v2.7): the DH ratchet advances only in response to
> a peer's new ratchet key, per the Signal specification. Earlier versions also rotated the sender's
> ratchet key every 20 messages; because a DH ratchet step is only valid once the peer holds the new
> public key, that could diverge both sides' DH inputs and permanently break a session where both
> parties were actively sending. Forward secrecy within a chain comes from the symmetric ratchet and
> is unaffected. `KeyRotationStrategy.AfterEveryMessage` is unchanged.

### Authentication & Integrity

- **Message Authentication** - AES-256-GCM authenticates every message body and, for 1:1 messages, every header field
- **Replay Protection** - 500-entry FIFO deduplication in chat sessions, per-sender message IDs in groups
- **Timestamp Validation** - A message timestamped more than 5 minutes ahead of the receiver's clock is rejected
- **Group Signatures** - Every group message and sender-key distribution must carry a valid Ed25519 signature
- **Key Validation** - X25519 public keys are checked against the full libsodium small-order point blacklist

### Memory Security

- **Secure Memory Handling** - Key material is pinned and zeroed via `sodium_memzero`, including superseded root keys, chain keys, retired ratchet private keys, and evicted skipped-message keys
- **Key Derivation** - HKDF for protocol keys; Argon2id (memory-hard, 64 MB, per-key random salt) for password-based keys
- **Constant-Time Operations** - Protection against timing attacks

---

## 🧪 Feature Maturity

Not every type in the public surface is backed by a real implementation. This table is the
authoritative list. Treat anything not marked ✅ as unavailable.

| Area | Status | Notes |
|------|--------|-------|
| X3DH + Double Ratchet | ✅ Implemented | Signal-style key agreement and ratcheting, authenticated headers |
| AES-256-GCM / Ed25519 / X25519 | ✅ Implemented | All via libsodium |
| Hybrid post-quantum key exchange | ✅ Opt-in | X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87 prekey signatures, HKDF-SHA-512, for 1:1 sessions. Needs OS support for ML-KEM/ML-DSA. Group, device and transport signatures remain Ed25519; see [Cryptographic-Inventory.md](Documentation/Cryptographic-Inventory.md) |
| Chat & group sessions | ✅ Implemented | Encrypt and decrypt, replay protection, forward secrecy, member management |
| Receiving chat through the transport | ✅ Implemented | Key exchanges answered, chat messages routed to their session in arrival order |
| Multi-device linking & sync | ✅ Implemented | Encrypted persistent device list, signed revocation |
| Session persistence | ✅ Implemented | Saved after every message and group change, atomic writes. Group invitations are not saved |
| HTTP / InMemory transport | ✅ Implemented | |
| Diagnostics | ✅ Implemented | Event log, health metrics, health checks in the report |
| **Sending through the client** | ❌ Not implemented | `SendChatMessageAsync` and `SendGroupMessageAsync` encrypt and return the message; `IChatSession.SendMessageAsync` throws. The application sends through its transport. Only `SendToDeviceAsync` uses the transport |
| **Group messages from the transport** | ❌ Not implemented | Not routed; pass them to `ProcessGroupMessageAsync` |
| **Most client options** | ⚠️ Not applied | See [Configuration](#-configuration) for the ones that are |
| **Key bundle upload and fetch** | ⚠️ Custom transport only | `UploadKeyBundleAsync` / `FetchRecipientKeyBundleAsync` need a transport that implements `IKeyBundleTransport`; neither built-in transport does |
| **WebSocket transport** | ⚠️ Not implemented | `TransportType.WebSocket` uses the HTTP transport |
| **Message batching** | ⚠️ Not wired | `MessageBatcher` exists; the client never batches and `BatchingOptions` has no effect |
| **Resilience (retry, circuit breaker, timeout)** | ⚠️ Not wired | An internal component the client does not use; `ResilienceOptions` has no effect |
| **WebRTC transport** | ⚠️ Stub | Echoes sent bytes back as received. `TransportType.WebRTC` gives the in-memory transport |
| **Session backup manager** | ⚠️ Stub | Returns hardcoded checksums; writes nothing to disk |
| **Connection pool** | ⚠️ Stub | Returns a connection that echoes sends as receives |
| **Advanced key rotation scheduling** | ⚠️ Stub | `Task.Delay` then a synthetic result; no keys are rotated |

---

## ⬆️ Upgrading to 3.1.0

No action needed for callers and no wire-format change; 3.0 and 3.1 clients interoperate.

`DiagnosticReport` gained `HealthChecks`, and its `ClientVersion` is now the real library
version. `Sodium.HkdfDerive` and `CryptoProvider.DeriveKey` now throw `ArgumentException` for
empty key material instead of deriving a key from a public constant.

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

## ⬆️ Upgrading from 2.7.x or earlier

Two earlier releases also changed formats. Both apply when upgrading from 2.7.x or earlier to
any later version.

**2.8.0 — group signatures.** The signed format of group messages and sender-key distributions
changed, so 2.7.x members and later members cannot verify each other's group messages. The
failure is silent: decryption returns `null`. Upgrade all members of a group together.

**2.7.0 — password-protected key storage.** `StoreKeyAsync()` / `RetrieveKeyAsync()` derive
their encryption key with a fresh random Argon2id salt per stored key, and the stored layout
changed from `nonce‖ciphertext` to `salt‖nonce‖ciphertext`. Password-protected keys written by
2.6.x and earlier cannot be read by 2.7.0 or later; re-store them before upgrading. Keys stored
without a password are unaffected, as are session files and device lists.

---

## 📦 Installation

Releases are published on the
[GitHub releases page](https://github.com/rbenzing/LibEmiddle/releases); LibEmiddle is not on
nuget.org. Each release carries three packages (`LibEmiddle`, `LibEmiddle.Abstractions` and
`LibEmiddle.Domain`), a `SHA512SUMS` file and a CycloneDX SBOM.

Download the three `.nupkg` files into a folder, then use that folder as a package source:

```bash
dotnet nuget add source /path/to/downloaded/packages --name libemiddle
dotnet add package LibEmiddle --version 3.1.4
```

### Requirements

- .NET 8.0 or .NET 10.0 (both LTS)
- Windows, Linux, or macOS
- libsodium native library (included in package)
- For `KeyExchangeMode.Hybrid` only: a recent Windows 11 or Windows Server 2025 build, or
  OpenSSL 3.5 or later

---

## 🔮 Future Roadmap

Not implemented, with no release assigned:

- **Sending through the client** - chat and group messages put on the transport by the client
- **Applying the remaining client options** - or rejecting the ones that cannot be honoured
- **WebRTC transport** - peer-to-peer delivery over WebRTC data channels. Today
  `WebRTCTransportStub` only echoes sent bytes back
- **WebSocket transport** - server push in place of polling
- **Session backup, connection pooling and scheduled key rotation** - currently stubs

---

## 📄 License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.

⚠️ **Important**: If you modify this software and provide it as a service over a network (e.g., SaaS), you must make the complete source code of your modified version available to all users.

See [LICENSE](LICENSE) file for details or visit https://www.gnu.org/licenses/agpl-3.0.html

---

## 🤝 Contributing

Contributions are welcome. Please follow the [Code of Conduct](CODE-OF-CONDUCT.md) and:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. If you changed shipped code, raise the version and add a changelog section
   (see [VERSIONING.md](VERSIONING.md); CI checks it)
6. Submit a pull request

---

## 📚 Documentation

The [Documentation/](Documentation/) folder contains the technical documentation:

- **Cryptographic Inventory**: Every algorithm in use and its post-quantum status ([Cryptographic-Inventory.md](Documentation/Cryptographic-Inventory.md))
- **Hybrid Post-Quantum Key Exchange**: ([PostQuantum-KeyExchange.md](Documentation/PostQuantum-KeyExchange.md))
- **Mailbox Transport Guide**: ([Mailbox-Transport-Guide.md](Documentation/Mailbox-Transport-Guide.md))
- **Message Flow**: ([Message-Flow-Sequence.md](Documentation/Message-Flow-Sequence.md))
- **System Architecture**: ([Full-System-Architecture.md](Documentation/Full-System-Architecture.md))
- **Sequence Diagrams**:
  - 1-to-1 chat ([1-to-1-Chat-Sequence.md](Documentation/1-to-1-Chat-Sequence.md))
  - Group chat ([Group-Chat-Sequence.md](Documentation/Group-Chat-Sequence.md))
  - Device linking ([Device-Linking-Sequence.md](Documentation/Device-Linking-Sequence.md)) and revocation ([Device-Revocation-Sequence.md](Documentation/Device-Revocation-Sequence.md))
  - Key rotation ([Key-Rotation-Sequence.md](Documentation/Key-Rotation-Sequence.md), [Advanced-Key-Rotation.md](Documentation/Advanced-Key-Rotation.md))
  - Message batching ([Message-Batching.md](Documentation/Message-Batching.md))

Some of these documents describe components that are stubs or not wired into the client; where
they disagree with [Feature Maturity](#-feature-maturity), the table is right.

Versioning and release rules are in [VERSIONING.md](VERSIONING.md), and the security policy in
[SECURITY.md](SECURITY.md).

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
