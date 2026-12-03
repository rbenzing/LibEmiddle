# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build, Test & Lint Commands

```bash
# Restore dependencies
dotnet restore

# Build (Debug or Release)
dotnet build --configuration Release
dotnet build --configuration Debug

# Run all tests
dotnet test --configuration Release --verbosity detailed

# Run a single test class
dotnet test --configuration Release --filter "ClassName=ChatSessionTests"

# Run a single test method
dotnet test --configuration Release --filter "FullyQualifiedName~ChatSessionTests.SomeTestMethod"

# Run tests with coverage
dotnet test --configuration Release --collect:"XPlat Code Coverage"

# Pack NuGet package
dotnet pack --configuration Release --output ./packages
```

Build settings enforce `TreatWarningsAsErrors=true` and `EnforceCodeStyleInBuild=true`, so all analyzer warnings must be resolved before a build succeeds. CS1591 (missing XML doc comments) is suppressed.

## Architecture Overview

LibEmiddle is a .NET 8 / .NET 10 end-to-end encryption library implementing X3DH + Double Ratchet protocols via libsodium, with an opt-in hybrid post-quantum handshake (`KeyExchangeMode.Hybrid`: X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87). `Documentation/Cryptographic-Inventory.md` lists every algorithm in use and what is still quantum-vulnerable. The solution has four projects:

| Project | Role |
|---------|------|
| **LibEmiddle** | Main library — all cryptographic logic, sessions, transport |
| **LibEmiddle.Abstractions** | Interface contracts only; no implementations |
| **LibEmiddle.Domain** | Domain models, DTOs, enums, constants — no external dependencies |
| **LibEmiddle.Tests.Unit** | MSTest test suite with Moq for mocking |

### Layered dependency flow
```
LibEmiddle → LibEmiddle.Abstractions → LibEmiddle.Domain
```
`LibEmiddle.Tests.Unit` references only `LibEmiddle` (internals are exposed via `InternalsVisibleTo`).

### Main library layout (`LibEmiddle/`)

- **API/** — `LibEmiddleClient` is the single public entry point. `LibEmiddleClientOptions` controls all configuration. Client implements `IAsyncDisposable`.
- **Protocol/** — `X3DHProtocol` (initial key agreement) and `DoubleRatchetProtocol` (continuous ratcheting). `ProtocolAdapter` bridges them. `X3DHOptions` fixes an endpoint's cipher suite; `RatchetKdf` selects the ratchet's key derivation by suite; `HybridHandshakeTranscript` builds what the hybrid suite signs and hashes.
- **Crypto/** — `CryptoProvider` wraps libsodium via `Sodium.cs` P/Invoke bindings. `AES.cs` handles AES-256-GCM. `SecureMemory.cs` manages zeroing of sensitive data.
- **Crypto/PostQuantum/** — `PostQuantumPrimitives` is the only caller of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), which come from the operating system through .NET's `MLKem` / `MLDsa` because libsodium has neither (1.0.22 adds ML-KEM-768 only, not ML-KEM-1024). `PlatformPostQuantumCrypto` and `PostQuantumCryptoFactory` expose them through `IPostQuantumCrypto`.
- **KeyManagement/** — `KeyManager` handles key lifecycle; `KeyStorage` persists keys encrypted with AES-GCM.
- **Sessions/** — `SessionManager` manages session lifecycle; `SessionPersistenceManager` handles bundle caching and recovery (Argon2id KDF for password-derived keys since v2.6.0).
- **Messaging/Chat/** — `ChatSession` handles 1-to-1 encrypted sessions with 500-entry replay-protection FIFO buffer.
- **Messaging/Group/** — `GroupSession` manages multi-party sessions with per-sender message IDs for replay protection.
- **Messaging/Transport/** — `MailboxManager` encrypts/decrypts; `HttpMailboxTransport` and `InMemoryMailboxTransport` implement `IMailboxTransport`. `SecureWebSocketClient` wraps TLS WebSocket.
- **MultiDevice/** — `DeviceManager`, `DeviceLinkingService`, and `SyncMessageValidator` implement device linking and revocation.

### Domain layer (`LibEmiddle.Domain/`)

- **Constants/ProtocolVersion.cs** — the wire protocol version (3.0), separate from the package version. Peers of another protocol major version are refused.
- **Enums/** — `KeyRotationStrategy` (Aggressive/Standard/Conservative/Adaptive), `SessionState`, `MemberRole`, `MessageType`, `SessionType`.
- **DTO/** — Serializable snapshots for all session types (used for persistence, never for wire format directly).
- **`LibEmiddleException`** — Typed exception with `LibEmiddleErrorCode` enum; always throw this instead of raw exceptions in library code.

### Abstractions layer (`LibEmiddle.Abstractions/`)

All public-facing interfaces live here: `IChatSession`, `IGroupSession`, `IDoubleRatchetProtocol`, `IX3DHProtocol`, `IMailboxTransport`, `IKeyManager`, `ISessionManager`, `IStorageProvider`, `IDeviceManager`, `ICryptoProvider`, etc. Implement these interfaces in `LibEmiddle`; never let implementations leak into Abstractions.

## Patterns & Anti-Patterns

**Core patterns — always apply:**
- Clone session state before mutating: `DeepCloneSession()` at entry of every encrypt/decrypt, return the clone, never modify the input object
- Semaphore over lock: `SemaphoreSlim(1,1)` for all async-safe state mutations; never use `lock()` in async paths
- Volatile + Interlocked disposal: `private volatile bool _disposed` checked via `ThrowIfDisposed()` on every public entry; set with `Interlocked.Exchange(ref _disposedFlag, 1)`
- Null-before-return for owned keys: when returning key material to a caller, set the local variable to `null` before the `finally` block so the finally doesn't clear what the caller now owns
- Secure-clear in finally: every method that produces intermediate key bytes wraps the work in try/finally and calls `SecureMemory.SecureClear()` on all temporaries — even on the success path
- Tuple returns for paired state: protocol methods return `(UpdatedSession?, ResultData?)` — never mutate session in-place and return a side-channel result
- Bounded eviction collections: replay-protection sets use a parallel Queue for FIFO eviction when the HashSet exceeds its cap; do the same for any unbounded accumulator
- Fire-and-forget events: raise domain events via `Task.Run(() => handler(...))` so event handlers can't hold the session lock
- Boolean validators, not throwing validators: key-validation helpers return `false` on bad input; only the caller that has context throws
- Constant-time ops: use `CryptographicOperations.FixedTimeEquals()` for key comparison, `Sodium.sodium_memcmp()` for raw byte comparison — never `==` or `SequenceEqual` on secrets
- One cipher suite per endpoint: `CipherSuite.Classical` (X25519 / Ed25519 / HKDF-SHA-256) or `CipherSuite.HybridMlKem1024MlDsa87` (adds ML-KEM-1024, ML-DSA-87, HKDF-SHA-512). An endpoint rejects bundles and handshakes of any other suite; never add negotiation or a fallback, because a fallback is a downgrade
- Carry the suite everywhere a session goes: every place that copies or serializes a `DoubleRatchetSession` must copy `CipherSuite`, or the session silently continues with the wrong key derivation and stops decrypting
- Length-prefix anything signed or hashed: build signing and transcript input with `CanonicalEncoding`, starting with a domain-separation label unique to that payload type
- Fail closed on configuration: a security setting that is accepted but not in effect is a bug. If a mode cannot be honoured, the client constructor throws `LibEmiddleException` with `UnsupportedConfiguration`
- One copy of session state: `DoubleRatchetSession.Clone()` is the only place a session is copied and `Sessions/DoubleRatchetSessionMapper.cs` the only place it is converted to or from its DTO. A new field goes in both, and `RatchetSessionStateTests` fails until it does
- Never change a message header after encryption: `SessionId`, `SenderDHKey`, `SenderMessageNumber`, `PreviousChainLength`, `Timestamp` and `MessageId` are authenticated with the ciphertext (`Protocol/MessageHeaderEncoding.cs`). A transport must deliver them exactly as produced
- Session IDs come from the handshake: `Protocol/HandshakeSessionId.cs` gives both parties the same ID. Never invent one per side; a message whose session ID does not match is rejected
- One published key bundle per identity: `SessionManager.GetLocalPublicKeyBundleAsync()` returns the stored bundle and rotates it after 6 days. A replaced bundle is retired, not discarded, and stays answerable until `Constants.RETIRED_PREKEY_RETENTION_MS` after its creation; never drop one earlier, and never keep one longer
- Incoming transport messages are routed one at a time, in arrival order (`LibEmiddleClient.RouteIncomingMailboxMessagesAsync`): a key exchange must have created its session before the chat message behind it is looked up. Never dispatch them concurrently
- One consumer for incoming messages: `MailboxManager` takes messages both from its own poll and from the transport's `MessageReceived` event, and announces each once, in order. A listening transport marks what it fetches as read, so anything that does not go through `MailboxManager.AcceptIncomingMessage` is lost
- README samples must run: `README.md` describes only what the code does. Before changing a sample, run it against the library; `Feature Maturity` in the README is the list of what is and is not implemented, and it changes in the same change as the code
- Default storage locations come from `Core/StoragePaths.cs` only. The test assembly redirects it, so no test reads or writes the real user profile
- Keep `Documentation/Cryptographic-Inventory.md` current: any change that adds, removes or changes an algorithm updates it in the same change

**Anti-patterns — never do:**
- Never call `Array.Clear()` on key material — use `SecureMemory.SecureClear()` which pins and calls `sodium_memzero`
- Never use `System.Security.Cryptography` asymmetric primitives — all asymmetric ops go through `CryptoProvider` → `Sodium`. The one exception is ML-KEM and ML-DSA, which libsodium does not provide: call them only through `Crypto/PostQuantum/PostQuantumPrimitives.cs`, never `MLKem` / `MLDsa` directly
- Never return a placeholder from a cryptographic API — if an algorithm or platform is unsupported, throw. A stub that returns random bytes or accepts any signature is worse than no implementation
- Never add unsafe blocks outside `Core/SecureMemory.cs` and `Core/Sodium.cs`
- Never swallow exceptions in catch — log and rethrow with context; `(null, null)` tuple returns are the only silent failure allowed and only in protocol decrypt paths
- Never share the cached key array — `GetKeyCopy()` returns a fresh copy; the cache retains the original
- Never use `Task.FromResult` to wrap genuinely async work — only for operations that are provably synchronous
- Never skip timestamp validation on incoming messages — reject anything negative or more than 5 minutes in the future (the clock-skew tolerance in `EncryptedMessage.IsValid()`) before touching crypto

## Key Conventions

- **Cryptography**: All crypto operations go through `CryptoProvider` → `Sodium` P/Invoke. Never use `System.Security.Cryptography` directly for asymmetric operations; libsodium is the source of truth. ML-KEM and ML-DSA are the exception and go through `PostQuantumPrimitives` (operating system cryptography); they need a recent Windows 11 / Windows Server 2025 build or OpenSSL 3.5+, and tests that need them call `PostQuantumTestSupport.RequirePlatformSupport()`.
- **Unsafe code**: Enabled in `LibEmiddle.csproj` solely for libsodium P/Invoke and `SecureMemory` zeroing. Do not add unsafe blocks elsewhere.
- **Nullable**: Nullable reference types are enabled project-wide (`Nullable=enable`). All public APIs must be null-annotated.
- **Async**: All I/O and session operations are async/await. Use `IAsyncDisposable` for resources that hold crypto state.
- **Events**: State changes (message received, member added, key rotated, session state changed) are surfaced via typed `EventArgs` subclasses in Domain.
- **Version bumps**: Any change to shipped code (`LibEmiddle/`, `LibEmiddle.Domain/`, `LibEmiddle.Abstractions/`, `runtimes/`, `Directory.Build.props`, `Directory.Build.targets`, `Directory.Packages.props`) raises `VersionPrefix` in `Directory.Build.props` by one patch, minor or major step, adds a `## [x.y.z] - date` section to `CHANGELOG.md`, and updates the version badge and install command in `README.md`, in the same change. Breaking API or wire-format changes are a major version and go under a `### Breaking` or `### Removed` heading. `ProtocolVersion.cs` changes only when the wire protocol does, and its major version only in a major release. `VERSIONING.md` has the rules; check with `bash .github/scripts/check-version.sh pr origin/main`.
- **Native binaries**: libsodium DLLs live in `runtimes/win-x64/native/` and `runtimes/win-x86/native/`. They are the same libsodium version (1.0.22) as the `libsodium` package in `Directory.Packages.props`, which is what tests and other platforms load; update the two together, and `Documentation/Cryptographic-Inventory.md` with them. Linux/macOS builds rely on the system-installed libsodium.

## CI/CD Notes

- `dotnet.yml` runs matrix builds (Debug + Release) on push/PR to `main`. Tests must pass in both configurations. On pull requests its `version-check` job fails if shipped code changed without a version bump and changelog section.
- Version tags (`v*`) trigger a GitHub Release with attached `.nupkg` files and auto-extracted changelog notes.
- `release.yml` is a manual workflow that releases the version already on `main`: it never edits the version, it checks, builds, tags and publishes it.
- `main` is the only long-lived branch.
