# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.1.4] - 2026-12-28

### Security

- **Session state was not saved after messages, so message keys were used again after a
  restart.** A session was written when it was created, and not after messages were sent or
  received. A restarted application that carried a conversation on derived keys it had already
  used: the recipient rejected the message, and a group's message counter started again from
  zero. Every release from 2.0.0 to 3.1.3 is affected.
  - The state is now stored after every message and every group change, before the result is
    returned. This applies to the client's methods and to `IChatSession` and `IGroupSession`
    used directly.
  - **Sessions saved by an earlier version still hold the state they were created with**,
    unless your application saved them itself with `SaveSessionAsync`. That cannot be
    repaired: delete such a session and open a new one, and for a group, rotate the key and
    share it again.

### Fixed

- A group reloaded after a restart got a new session ID, so saving it added a second copy.
- Group members, the position of each member's sender key, and the record of messages already
  read were not saved. After a restart the member list held only yourself, messages from a
  member who joined partway through could not be read, and a group message could be accepted
  a second time.
- A group whose ID contains `-` could not be reloaded.
- Two identities that shared a storage directory or key store overwrote each other's copy of a
  session they were both part of.

### Changed

- Sending or receiving a message writes to disk. If the state cannot be stored, the call throws
  `LibEmiddleException` with the new error code `StorageError`; `ProcessChatMessageAsync` and
  `ProcessGroupMessageAsync` return null, as for any message they cannot process. A message
  that arrives through the transport at such a moment is logged and not delivered.
- Session files are now named for the identity they belong to. Files written by earlier
  versions are still read, and are renamed when first loaded. Earlier versions cannot read the
  new files, so going back to one loses those sessions.

## [3.1.3] - 2026-12-28

### Security

- **A handshake in another peer's name could cut off that peer.** Anyone who could deliver a
  key exchange message could put a peer's public key in it. The session it created could not
  read anything, but it took over the peer's place: the peer's later messages were rejected,
  and `SendChatMessageAsync` could pick the unusable session and fail. Every release from
  2.6.0 to 3.1.2 is affected.
  - A chat message is now processed by the session it names in
    `EncryptedMessage.SessionId`, whatever its sender key says.
  - `SendChatMessageAsync(recipientPublicKey, ...)` ignores a session that has not yet
    received a message from the peer. If there is no other session, it opens one, which needs
    the peer's key bundle; before, it failed with "Receiver's ratchet public key not set".
  - A session created from an incoming handshake is still no proof of who sent it until a
    message has arrived through it. `SessionManager.TryGetSessionIdBySenderKey` is no longer
    used by the library; do not rely on it to identify a peer's session.

## [3.1.2] - 2026-12-28

### Security

- **A forged sender key on a key exchange message let an attacker read messages meant for
  someone else.** The session was filed under `MailboxMessage.SenderKey`, which the handshake
  does not cover. Whoever could deliver a message could run a handshake with their own keys,
  name another peer as the sender, and then receive what the recipient sent to that peer
  through `SendChatMessageAsync`. A key exchange message whose sender key is not the identity
  key of its handshake is now refused. Every release from 2.0.0 to 3.1.1 is affected, in both key
  exchange modes. A session created by an earlier version is not checked again: if a mailbox
  may have been tampered with, delete the sessions that incoming handshakes created and open
  them again.
- **A device sync message that named no sender was accepted without a signature check.**
  `ProcessSyncMessage` now returns `null` for it. Producing such a message took the private
  key of one of the two devices. Every release from 2.0.0 to 3.1.1 is affected.

## [3.1.1] - 2026-12-28

### Security

- **`Microsoft.Bcl.Cryptography` is updated from 10.0.0 to 10.0.16.** Version 10.0.0 has a high
  severity denial of service vulnerability (CVE-2026-128145,
  [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg)). The package is
  used on .NET 8 only, where ML-KEM and ML-DSA come from it.

## [3.1.0] - 2026-12-02

### Added

- **`DiagnosticReport.HealthChecks`**, a `HealthCheckSummary` for each health check: its
  name, status, description, error, data and duration.

### Fixed

- **A listening client lost every message that arrived after it started listening**, with
  the HTTP and in-memory transports. Once listening, a transport fetches its mailbox itself,
  marks what it fetches as read and raises an event. Nothing took the messages from that
  event, so they were marked as read and never delivered; only messages already waiting when
  listening started got through. The client now takes messages from the transport's event as
  well as from its own poll, and announces each one once, in arrival order.
- **The HTTP and in-memory transports discarded every key exchange message**, so a session
  could not be established through either. They require a valid encrypted payload, and a key
  exchange message has none: its handshake is carried in metadata. They now accept a key
  exchange message that carries handshake metadata. Every other message type still needs a
  valid payload.
- **A diagnostic report did not contain its health check results.** Generating a report ran
  every registered health check and then threw the results away, so a failing check was
  invisible in the report it was run for. A check that throws is recorded as critical.
- **A diagnostic report gave its client version as `2.5.0`**, whatever the version. It is
  now the version of the library that produced the report.
- **Key derivation from empty key material returned a key anyone could compute.** Given no
  input keying material, HKDF-SHA-256 quietly used the protocol version string in its place,
  so the "derived" key depended only on public values and looked like any other key.
  `Sodium.HkdfDerive` and `CryptoProvider.DeriveKey` now throw `ArgumentException` instead.
  No code in the library called them that way.
- **The key store's in-memory cache was not safe to use from several threads.** A client
  shares one key store between its sessions, devices and identity, which read and write it
  concurrently, and the cache was a plain dictionary. It is now a concurrent one. No failure
  from this was reproduced; the fix follows from the dictionary's documented limits.

### Changed

- **libsodium is updated from 1.0.20 to 1.0.22**, both the `libsodium` package dependency and
  the Windows binaries shipped in `runtimes/`. Every libsodium function the library calls is
  present in the new binaries and the full test suite passes against them. The update brings
  upstream's security fix to `crypto_core_ed25519_is_valid_point()`, which the library uses to
  validate Ed25519 public keys. The library still starts on libsodium 1.0.20 or later; it
  needs nothing that 1.0.22 adds. The hybrid handshake continues to take ML-KEM-1024 and
  ML-DSA-87 from the operating system: libsodium 1.0.22 has ML-KEM-768 only.
- **The README describes the library as it is.** Most of its samples called methods and set
  options that do not exist, and it presented unimplemented features as available. Every
  sample has been rewritten against the real API and run. It now says which client options
  are applied (most are accepted and have no effect), that the client does not put chat or
  group messages on the transport, and that releases are published on GitHub, not nuget.org.
  The coverage badge, which claimed 90% and was not measured, is removed.

## [3.0.0] - 2026-12-02

Major release: the 1:1 wire protocol and parts of the public API change incompatibly.
**A 3.0 client and a 2.x client cannot exchange 1:1 messages.** Upgrade both ends of a
conversation together.

### Breaking

- **Protocol 3.0: message headers are authenticated.** A 1:1 message's header (session ID,
  ratchet key, message number, previous chain length, timestamp and message ID) is now bound
  to its ciphertext as AES-GCM associated data, as the Double Ratchet specification requires.
  Previously the header was not authenticated at all. Changing it made most messages fail,
  but not all: lowering the message number of the message the receiver expected next still
  decrypted, moved the receiver's counter backwards while its key chain moved forwards, and
  left the session unable to read anything sent afterwards. One altered message could
  permanently break a session. A previous chain length, timestamp or message ID changed in
  transit was accepted without any error.

  What this means when upgrading:
  - A 2.x peer is refused with a stated reason instead of failing to decrypt: its key
    bundles do not validate (`ProtocolVersion` must be 3.x; a bundle with no version is
    rejected) and its key exchange messages are ignored with a logged warning.
  - Sessions stored by 2.x are still loaded. They work again once both peers run 3.0;
    messages in transit during the upgrade cannot be read.
  - Device sync messages carry the protocol version too, so linked devices must be upgraded
    together.
  - Code that changes `SessionId`, `SenderDHKey`, `SenderMessageNumber`,
    `PreviousChainLength`, `Timestamp` or `MessageId` of an `EncryptedMessage` after
    encrypting it now produces a message that is rejected. Transports must deliver these
    fields exactly as produced.
- **Session IDs are derived from the handshake.** Both parties compute the same ID from the
  two identity keys and the initiator's ephemeral key. Before, each side invented its own,
  and since a message is rejected unless its session ID matches, a session created through
  `LibEmiddleClient` on one machine could never be read by a `LibEmiddleClient` on another.
  `ProtocolAdapter.PrepareSenderSessionAsync` and `PrepareReceiverSessionAsync` take the
  session ID as an optional argument now; leave it out to get the derived ID.
- **`ILibEmiddleClient` has two new members**, `CreateKeyExchangeMessage` and the
  `ChatSessionEstablished` event. Implementations of the interface must add them.
- **A message timestamped more than 5 minutes ahead of the receiver's clock is rejected.**
  `DoubleRatchetProtocol.Decrypt` allowed one hour, while `EncryptedMessage.IsValid()` and
  the documented rule allowed five minutes. Both now use `Constants.MAX_CLOCK_SKEW_MS`. A
  peer whose clock runs more than five minutes fast can no longer be read until its clock is
  corrected. Old messages are unaffected: there is no lower bound.
- **`GetPublicKeyBundleAsync` returns the client's one current bundle** instead of creating a
  new bundle on every call. Its argument only matters when a bundle has to be created.
  `CreateLocalKeyBundleAsync` still creates a new bundle, and now replaces the stored one.
- **`SecurityPolicy.MinimumProtocolVersion` defaults to `"3.0"`**, and `"2.x"` values no
  longer admit 2.x peers, because protocol 2 is not supported.
- The renames and removals listed under *Renamed* and *Removed* below.

### Added

- **Hybrid post-quantum key exchange (`KeyExchangeMode.Hybrid`), opt-in.** 1:1 sessions can
  now be established with X25519 combined with ML-KEM-1024 (FIPS 203), following Signal's
  PQXDH design. Prekeys are signed with both Ed25519 and ML-DSA-87 (FIPS 204), and the
  handshake and Double Ratchet derive keys with HKDF-SHA-512. A session key stays secret
  unless both X25519 and ML-KEM-1024 are broken. Requires ML-KEM and ML-DSA from the
  operating system (a recent Windows 11 or Windows Server 2025 build, or OpenSSL 3.5 or
  later). It does not make group, device or transport signatures quantum-resistant; see
  `Documentation/Cryptographic-Inventory.md` for exactly what is and is not covered.
- **Cipher suites.** `CipherSuite` identifies the algorithms of a bundle, handshake and
  session. A client uses exactly one suite and nothing is negotiated, so a session cannot
  be downgraded. Hybrid clients only establish sessions with other hybrid clients.
- **`X3DHPublicBundle.ComputeIdentityFingerprint()`** for comparing a peer's identity out
  of band. In hybrid mode it covers the ML-DSA-87 identity key as well as the Ed25519 key.
- **Real ML-KEM and ML-DSA behind `IPostQuantumCrypto`** for ML-KEM-512/768/1024 and
  ML-DSA-44/65/87, backed by the operating system's cryptographic library.
- **`Documentation/Cryptographic-Inventory.md`**: every algorithm in use, its post-quantum
  status, the design decisions, and the remaining gaps in priority order.
- **Build provenance and SBOM for release packages** in the CI workflows.
- **`LibEmiddleClient.CreateKeyExchangeMessage(session)`** builds the key exchange message
  for a session the client opened, to be delivered to the recipient and passed to its
  `ProcessKeyExchangeMessageAsync`. There was no supported way to produce this message.
- **The client's own key bundle is kept in key storage.** The prekeys a client publishes
  survive a restart, so a key exchange message that was sent while the client was offline
  can still be answered. A used one-time prekey's private key is destroyed, in memory and at
  rest, and the prekey is no longer included in the published bundle.
- **Key exchange messages that arrive through the transport are answered automatically.**
  The client creates the session and raises the new `ChatSessionEstablished` event with it.
  Subscribe to the session's `MessageReceived` event in the handler to receive what the peer
  sends; the handler completes before the peer's next message is processed.
- **A replaced key bundle is still answered for a limited time.** A peer may have fetched a
  bundle before it was replaced, and its key exchange message may wait in a mailbox for days.
  The replaced bundle is retired and kept, in key storage too, until 14 days after it was
  created (the 7 days a peer will accept it for, plus the 7 days a message may wait). Its
  private keys are then destroyed. At most 8 retired bundles are kept.
- **The published bundle is rotated.** `GetPublicKeyBundleAsync` replaces a bundle that is
  more than 6 days old, before peers start refusing it at 7 days.
- **`DoubleRatchetProtocol` accepts a `TimeProvider`.**
- **`X3DHKeyBundle.RemoveOneTimePreKeyPrivate`.**
- **A version check for pull requests** (`.github/scripts/check-version.sh`, run by the
  `version-check` job). See `VERSIONING.md`.

### Changed

- **`SecurityPolicy.MinimumProtocolVersion` is now enforced.** Bundles and the client's own
  configuration are checked against it. It must be `major.minor` and no newer than the
  library's protocol version (3.0); a client configured with anything else
  refuses to start. `LibEmiddleClientBuilder.CreateForProduction` previously set it to
  `"2.5"`, a package version rather than a protocol version, and now uses the current
  protocol version. In the classical suite the peer's version is not signed, so there the
  check guards against misconfiguration, not against an attacker.
- **`ProtocolVersion.IsCompatible` no longer accepts a newer major version** than the
  library implements.
- **Key bundles carrying fields their suite does not use are rejected**, as are bundles of
  a different suite than the client's.
- **`PostQuantumOptions` defaults** to ML-KEM-1024 with no fallback algorithms.
- **The package license metadata is `AGPL-3.0-or-later` for all three packages.**
  `LibEmiddle.Domain` and `LibEmiddle.Abstractions` previously declared MIT, contradicting
  the repository's LICENSE file. The package version now comes only from
  `Directory.Build.props`; `LibEmiddle.csproj` carried a stale `2.6.2`.

- **Diagnostics no longer contact a third party.** The network health check requested
  `https://www.google.com` whenever a diagnostic report was generated, telling a third party
  that the library was in use and from which address. It now opens a TCP connection to the
  client's own configured server, and makes no network check when no server is configured.
  `LibEmiddleDiagnostics` takes the server endpoint as a constructor argument.
- **Releases are versioned in the pull request that makes the change.** `release.yml` no
  longer chooses a version or commits to `main`; it tags and publishes the version already
  there. The repository has a single long-lived branch, `main`.

### Removed

- **`PostQuantumCryptoStub`.** It returned random bytes for every operation and its
  `VerifyAsync` returned `true` for any signature of the right length.
  `PostQuantumCryptoFactory` now returns a working implementation or throws.
- **`PostQuantumCryptoFactory.CreateWithCustomAlgorithms`**, which ignored its argument.
- **`SecurityPolicyOptions.KeyExchangeMode` and `SecurityPolicyOptions.EnablePostQuantumFallback`.**
  They duplicated the properties of the same name on `LibEmiddleClientOptions` and nothing
  read them. The builder's `UseKeyExchangeMode` and `EnablePostQuantumFallback` now set the
  `LibEmiddleClientOptions` properties.

### Fixed

- **A key exchange mode that was not in effect was silently accepted.**
  `KeyExchangeMode.Hybrid` and `KeyExchangeMode.PostQuantum` passed validation but every
  session was classical. `Hybrid` is now implemented; `PostQuantum`,
  `EnablePostQuantumFallback`, and `Hybrid` on a platform without ML-KEM/ML-DSA make the
  client constructor throw `LibEmiddleException` (`UnsupportedConfiguration`).
- **Receipts for a sender with no established session were encrypted under keys the sender
  could never derive.** `MailboxManager` invented a session from an HKDF over the sender's
  public key salted with the local private key, which is not a key agreement. Receipts are
  now sent only inside an existing session.
- **Stored keys on non-Windows platforms were wrapped with a key derived from the machine
  name and user name**, which are not secrets. They are now wrapped with a random master
  key in `~/.libemiddle/master.key`, readable only by its owner. Existing data is still
  read and is re-protected on first use.
- **A partially written identity could become permanent.** The identity private and public
  keys are stored separately; if only the public key was rewritten, the client loaded a
  mismatched pair and nothing it signed could be verified. The public key is now always
  derived from the private key and the stored copy repaired.
- **Concurrent readers of a stored key locked each other out**, and the failed read was
  treated as "no key stored".
- **`LibEmiddleDiagnostics.Dispose()` always threw** (`ChannelClosedException`), and its
  report always claimed `KeyExchangeMode.Classical` regardless of configuration.
- **`LibEmiddleClient` could not answer a key exchange.** `GetPublicKeyBundleAsync` and
  `ProcessKeyExchangeMessageAsync` each created a fresh key bundle, so an incoming handshake
  was always processed with private keys unrelated to the public prekeys the peer had used,
  and key agreement failed every time. Both now use the client's one stored bundle.
- **Messages arriving through the transport were mishandled in three ways.** A key exchange
  message was handed to the chat-message path, which could do nothing with it. Messages were
  dispatched concurrently, so a chat message could be looked up before the key exchange ahead
  of it had created its session, and was then dropped. And a chat message that was decrypted
  had its text discarded: nothing delivered it to the application. Messages are now routed
  one at a time in arrival order, key exchanges are answered, and decrypted text is delivered
  through the session's `MessageReceived` event.
- **Two deliveries of the same key exchange message could both be answered**, if they were
  processed at the same moment. Handshakes are now answered one at a time.
- **About one session in eight was silently never saved.** Session IDs embedded part of a
  Base64 key, and an ID containing `/` was refused by the session store as a path traversal
  attempt; the failure was only logged. Session IDs are now hexadecimal.
- **A repeated key exchange message replaced the live session.** Processing the same
  handshake again (redelivery by the transport, or a replay) pointed the sender's routing at
  a new session in its initial state, which could not read the peer's next messages. A
  handshake whose session already exists is now ignored.
- **The previous send-chain length was lost whenever a session was saved, exported or
  cloned.** After a restart, the next message told the peer that the previous chain had been
  empty, so the peer discarded the keys of messages still in transit and could never read
  them. The field was missing from all five copies of the session-copying code; saving,
  export and cloning now share one mapping and one clone.
- **`SecureWebSocketClient` did not transmit the previous chain length**, re-stamped the
  timestamp after encryption and re-formatted the message ID on receipt.
- **Session export failed for a session holding skipped message keys**, because they were
  written as a JSON object keyed by an object. They are written as a list, as session
  persistence already did.

### Renamed

- **`PostQuantumAlgorithm` members now use the FIPS names**: `Kyber512/768/1024` are
  `MlKem512/768/1024` and `Dilithium2/3/5` are `MlDsa44/65/87`. The numeric values are
  unchanged. The standardized algorithms are not interoperable with the earlier Kyber and
  Dilithium submissions the old names referred to.

## [2.8.0] - 2026-09-15

### Security

- **Group signature verification is now mandatory.** Both `ValidateGroupMessage` and
  `ProcessDistributionMessage` previously skipped verification when a message carried no
  signature, treating it as valid. Because `SenderIdentityKey` is public and the transport
  is untrusted, an attacker able to write to the transport could send an unsigned
  sender-key distribution bearing a member's identity key and an attacker-chosen chain
  key, then impersonate that member. No *sending* path in the library ever produced an
  unsigned message, so this rejects only forgeries. (One receive path,
  `LibEmiddleClient.Helpers.cs`'s `RouteGroupMessageAsync`, does construct an
  `EncryptedGroupMessage` without a `Signature` — but it also omits
  `RotationEpoch`, taking the type's default of `0` against an always-non-zero real value,
  which already broke the AES associated data and made it unable to decrypt anything before
  this release. Nothing in the library sends that message type and no test exercises it; it
  is a pre-existing, non-functional route, not a consequence of this change.)
- **Null ciphertext no longer crashes the process (denial of service).** A malformed group
  message with a null `Ciphertext`, a valid member's `SenderIdentityKey`, and a well-formed
  nonce reached the AES decryption path uncaught: `Ciphertext?.Length == 0` is false when
  `Ciphertext` is null, so the guard intended to reject empty ciphertext accepted null, and
  the resulting `ArgumentNullException` propagated out of `DecryptMessageAsync` because the
  wrapping `try` had only a `finally`, no `catch`. This was remotely triggerable by any
  party able to submit a group message. Null ciphertext is now rejected explicitly before
  it reaches the signing/decryption path.
- **Wrong-length signature no longer crashes the process (denial of service).** A malformed
  group message could carry a `Signature` that was non-null and non-empty but not exactly
  64 bytes. `ValidateGroupMessage` and `ProcessDistributionMessage` rejected only a null or
  zero-length signature, so a wrong-length one reached `Sodium.SignVerifyDetached`, which
  throws `ArgumentException` rather than returning `false` for any length other than
  `Constants.ED25519_SIGNATURE_SIZE`. That exception propagated out of
  `DecryptMessageAsync`/`ProcessDistributionMessage` uncaught, crashing the receiving
  session. Both guards now reject a wrong-length signature the same way they reject an
  absent one.
- **Replay-set eviction is now insertion-ordered.** Eviction used
  `ConcurrentDictionary.Keys.Take()`, which guarantees no ordering, so a recently seen
  message ID could be evicted while older ones survived.

### Breaking

- **Group signature format changed.** Fields in the signed byte string are now
  length-prefixed with a 4-byte big-endian length, `SenderIdentityKey` is always
  included, and a one-byte domain-separation tag (`0x01` for messages, `0x02` for
  sender-key distributions) is prepended to the signed payload. Previously fields were
  concatenated without prefixes, so distinct field decompositions could produce identical
  signing input and a signature did not uniquely commit to the message it covered; and
  without the domain tag, a byte string valid for one payload type could in principle
  parse as the other, since both signing contexts share a single Ed25519 identity key. Not
  exploitable in the shipped code today, but closed now because the wire format is about
  to be frozen by golden vectors.

  **2.8.0 peers cannot verify group messages or sender-key distributions from 2.7.x
  peers, or vice versa.** All members of a group must upgrade together. One-to-one chat
  sessions are unaffected.

  **This failure is silent.** Group messages carry no protocol-version field, and
  `ProtocolVersion.IsCompatible` treats every 2.x peer as compatible, so a mixed-version
  group does not detect the mismatch. Cross-version messages are rejected one at a time and
  `DecryptMessageAsync` returns `null` — no exception reaches the caller. The rejections are
  recorded via `LoggingManager.LogSecurityEvent` (message: "signature verification failed"),
  so **enable security-event logging before upgrading a group incrementally**, or the
  symptom is simply that some members stop receiving messages with no error surfaced.

  **Note on version numbering.** `VERSIONING.md` reserves MAJOR for "breaking changes to
  the public API or protocol", so by that rule this change belongs in 3.0.0. It ships as a
  minor deliberately: the public API is unchanged, and the backward-compatible security
  fixes above were judged too important to hold behind the v3.0 milestone. Do not infer
  from the version number that 2.7.x and 2.8.0 group members interoperate — they do not.

## [2.7.0] - 2026-08-02

Security and protocol-correctness release. Fixes two key-handling defects that could zero or
corrupt live private keys, three Double Ratchet deviations from the Signal specification, and a
password-KDF weakness. All 546 unit tests pass on `net8.0` and `net10.0`.

### Added
- **Double Ratchet `PN` header field**: `EncryptedMessage.PreviousChainLength` and
  `DoubleRatchetSession.PreviousSendChainLength` implement the Signal header's previous-chain-length
  field, which is required to recover message keys left unclaimed in a receiving chain when a DH
  ratchet step replaces it. Absent on messages from older versions, where it defaults to `0`.
- **Explicit key-format conversion**: `KeyConversion.ConvertPublicKeyToX25519(byte[], bool inputIsEd25519)`
  converts a public key using a caller-declared format instead of guessing. Prefer it over the
  format-sniffing `ConvertEd25519PublicKeyToX25519(byte[])`.

### Fixed
- **Ed25519/X25519 key type confusion (critical)**: `KeyConversion.ConvertEd25519PublicKeyToX25519()`
  identified a key's format by trying Ed25519 validation first. Ed25519 and X25519 public keys are
  both 32 opaque bytes, and roughly **12.4%** of X25519 public keys (measured 2 486 / 20 000) also
  decode as valid Ed25519 points, so that fraction of already-X25519 keys was silently converted into
  a different key. `DeviceManager.ProcessSyncMessage()` now matches a sender hint against the stored
  key verbatim before attempting any conversion, making device lookup deterministic. This was the
  cause of intermittent `MultiDeviceSynchronization_ShouldRecoverFromMessageLoss` failures.
- **Private key destroyed by its own callers (critical)**: `CryptoProvider.ConvertEd25519PrivateKeyToX25519()`
  returned the caller's array unchanged when given a 32-byte key. All four call sites clear the
  returned buffer in a `finally` block, so the call zeroed the live device/identity private key. It
  now returns a copy. `MailboxManager` likewise no longer aliases `_identityKeyPair.PrivateKey`.
- **Unilateral ratchet rotation broke sessions**: `KeyRotationStrategy.Standard` rotated the sender's
  DH ratchet key every 20 messages regardless of whether the peer had received it. A DH ratchet step
  is only valid as a *response* to a new peer ratchet key; when both parties rotated before receiving
  the other's key, their DH inputs diverged and the session became permanently unrecoverable.
  Rotation is now driven solely by `Decrypt()` on receipt of a new `SenderDHKey`.
- **Out-of-order messages lost across ratchet steps**: `SkipReceiverMessageKeysAsync()` was a no-op.
  It is replaced by `SkipReceiverMessageKeys()`, which uses the new `PN` field to derive and retain
  the unclaimed keys of the outgoing chain before it is discarded.
- **Sent message keys retained (forward secrecy)**: `Encrypt()` stored up to 100 used message keys in
  `DoubleRatchetSession.SentMessages`, which is serialized to disk. Anyone obtaining a persisted
  session could decrypt previously sent traffic. Message keys are no longer retained after use.
- **Fixed application-wide Argon2id salt**: `StoreKeyAsync()`/`RetrieveKeyAsync()` derived their
  encryption key with a hardcoded salt, so every user sharing a password shared an encryption key and
  a single precomputation table applied to all installations. Each stored key now carries a fresh
  random 16-byte salt. **Breaking:** the stored blob layout changed from `nonce‖ciphertext` to
  `salt‖nonce‖ciphertext`; password-protected keys written by earlier versions cannot be read.
- **X25519 small-order point blocklist was inert**: one of the three entries in
  `Sodium.SMALL_ORDER_POINTS` was a hex string passed to `Convert.FromBase64String()`, decoding to 48
  bytes and therefore never matching a 32-byte key. Replaced with the full 12-entry libsodium
  blacklist, hex-decoded, including the non-canonical high-bit-set encodings.
- **Session clone shared key material**: `DeepCloneSession()` copied every byte array except
  `RootKey` and the ratchet key pair, which were shared by reference — so clearing the clone destroyed
  the caller's session state. All arrays are now copied.
- **Superseded keys left in memory**: retired root keys, chain keys, ratchet private keys, evicted
  skipped-message keys, and decrypted plaintext buffers are now zeroed via `SecureMemory.SecureClear()`
  on both success and failure paths.
- **Skipped-key eviction order**: the skipped-message-key cache evicted via `Dictionary.Keys.Take()`,
  whose enumeration order is unspecified and unrelated to age. Eviction is now ordered by message
  number, and every evicted key is zeroed.
- **Skipped-key consumption on failure**: a skipped message key was removed from the cache before
  decryption was attempted, discarding it if decryption failed. It is now consumed only on success.
- **`Nonce.GenerateNonce(ReadOnlySpan<byte>, uint)` always threw**: the method allocated a
  `Constants.NONCE_SIZE` (12-byte) buffer and then sliced `[..16]`, guaranteeing
  `ArgumentOutOfRangeException`. The salt buffer is now sized independently of the nonce.
- **Redundant key copies in `AES`**: `Decrypt()` called `key.ToArray()` twice — once purely as a null
  check on a freshly allocated array, which can never be null — leaving both copies of the key on the
  heap unzeroed. Both `Encrypt()` and `Decrypt()` now use a single copy, cleared in a `finally`.

## [2.6.2] - 2026-06-19

### Added
- **Multi-Framework Targeting**: Library now targets both `net8.0` and `net10.0` (both LTS). NuGet package ships a `lib/net8.0/` and `lib/net10.0/` asset, giving consumers first-class builds on either runtime.
- **Centralized Package Management**: All NuGet dependency versions centralised in `Directory.Packages.props`; no inline `Version=` attributes in project files.
- **NuGet Package Source Mapping**: `NuGet.config` restricts all package resolution to `nuget.org`, preventing dependency-confusion attacks.
- **Package Validation**: `EnablePackageValidation=true` enforces identical public API surface across both TFMs on every `dotnet pack`.
- **CI TFM Matrix**: GitHub Actions now runs a `tfm: [net8.0, net10.0]` matrix axis so each framework is independently built and tested on every push.

### Changed
- **MSTest upgraded**: Test project bumped from 2.2.10 to 3.11.1.
- **Microsoft.Extensions.\* upgraded**: `DependencyInjection.Abstractions` and `Logging.Abstractions` upgraded from 9.0.4 to 10.0.0, picking up native `net10.0` TFMs.
- **Microsoft.CodeAnalysis.NetAnalyzers upgraded**: 8.0.0 → 10.0.100 (SDK RTM build).

### Fixed
- **CA2264**: Removed five dead `ArgumentNullException.ThrowIfNull()` calls on `KeyPair readonly struct` parameters (`DeviceLinkingService`, `ProtocolAdapter`, `DoubleRatchetProtocol`, `SessionPersistenceManager`, `X3DHProtocol`). `ThrowIfNull` on a non-nullable value type is a no-op; struct fields are already validated in the constructor.
- **Microsoft.TestPlatform removed from library project**: The test-runner package was incorrectly referenced as a production dependency of `LibEmiddle.csproj`; it has been removed.

## [2.6.0] - 2026-03-21

### Added
- **Bundle Caching**: `SessionPersistenceManager` now includes `SaveKeyBundleAsync()` and `LoadKeyBundleByIdentityKeyAsync()` for caching recipient X3DH key bundles to disk, enabling session creation from a bare identity key after the first exchange
- **Password KDF Overload**: New `CryptoProvider.DeriveKeyFromPassword(string password, byte[] salt)` overload accepting a caller-supplied random salt for non-deterministic key derivation
- **Shared Key Conversion Helper**: New `LibEmiddle.Core.KeyConversion.ConvertEd25519PublicKeyToX25519()` consolidating duplicate Ed25519→X25519 conversion logic previously spread across `DeviceManager` and `DeviceLinkingService`
- **Unit Tests**: Added 60+ new unit tests covering `MessageSigning`, `AES` detached encryption, `Nonce` thread-safety, `EnhancedFileStorageProvider`, `PostQuantumCrypto`, stub infrastructure visibility, and `SessionManager` bundle/group session paths
- **Group Replay Protection**: `GroupSession` now detects and rejects duplicate messages using a per-sender `_seenMessageIds` set (capped at 1 000 entries) checked before decryption; replay attempts return `null` without exposing ciphertext errors
- **Group Member-Removal Key Rotation**: `GroupSession.RemoveMemberAsync()` automatically rotates the chain key via `RotateKeyInternalAsync()` after each successful removal, ensuring forward secrecy for the remaining group; attempting to remove a non-member is a no-op and does not rotate the key
- **Chat Session Replay Protection**: `ChatSession` tracks processed message IDs in a 500-entry FIFO ring buffer (`_processedMessageIds`); duplicate messages return `null` by default or throw `InvalidOperationException` when `throwOnReplay: true` is passed to `DecryptAsync`
- **Device List Persistence**: New `DeviceStorage` class persists the linked-device list to an AES-GCM–encrypted file (fresh key and nonce per write, atomic temp-then-rename) so devices survive process restarts; `DeviceManager` accepts an optional `storagePath` and lazily loads the list on first access via double-checked locking
- **`LibEmiddleException`**: New domain exception type (`LibEmiddle.Domain.Exceptions.LibEmiddleException`) inheriting from `Exception`, carrying a typed `ErrorCode` property (`LibEmiddleErrorCode` enum with 12 values: `Unknown`, `InvalidBundle`, `ReplayDetected`, `DecryptionFailed`, `TransportError`, `KeyNotFound`, `SessionNotFound`, `DeviceNotFound`, `OPKExhausted`, `InvalidKey`, `InvalidMessage`, `PermissionDenied`)
- **Mailbox Listener Auto-Start**: `LibEmiddleClient.StartListeningAsync()` now automatically calls `_mailboxManager.Start()` so incoming-message polling begins without a separate call
- **Sender Identity Routing**: `EncryptedMessage` now carries a `SenderIdentityKey` field; `ProcessChatMessageAsync` uses it for O(1) session lookup by sender key rather than iterating all sessions
- **OPK Consumption Tracking**: `OPKManager.TryConsume()` marks one-time prekeys as consumed and triggers automatic replenishment when the available count falls below the configured threshold
- **`IAsyncDisposable` on `LibEmiddleClient`**: `LibEmiddleClient` now implements `IAsyncDisposable` in addition to `IDisposable`, using the canonical `DisposeAsync → Dispose(true) → GC.SuppressFinalize` pattern for safe `await using` cleanup

### Changed
- **Password Key Derivation**: Migrated from HKDF with a fixed static salt to **Argon2id** (via libsodium's `crypto_pwhash`) for memory-hard password-based key derivation (64 MB, 2 passes). The deterministic overload uses a fixed application-specific salt; the new overload accepts a random salt
- **CreateSessionAsync Bundle Handling**: Now accepts a serialized `X3DHPublicBundle` as UTF-8 JSON bytes and automatically caches the bundle via `SaveKeyBundleAsync()` for future bare-key lookups
- **GetOrCreateRecipientBundleAsync**: Replaced stub implementation (threw `InvalidOperationException`) with a proper lookup using the new `LoadKeyBundleByIdentityKeyAsync()`. Throws `ArgumentException` with a descriptive message if no cached bundle is found
- **Batch Serialization**: Replaced reflection-based `MakeGenericMethod` in `BatchAsync` with the BCL's `JsonSerializer.Serialize(object?, Type, JsonSerializerOptions?)` overload, eliminating runtime reflection
- **Disposal Guards**: Changed all `bool _disposed` fields to `volatile bool _disposed` across all `IDisposable` classes for correct thread-safe disposal checks
- **Timer Callback**: `EnhancedFileStorageProvider.CleanupExpiredItems` refactored to `async void` + inner `DoCleanupExpiredItemsAsync()` pattern, eliminating the `.Wait()` call that could deadlock on synchronization contexts
- **`SecureWebSocketClient` Exceptions**: Transport-layer failures now throw `LibEmiddleException` with `LibEmiddleErrorCode.TransportError` (wrapping the original exception as `InnerException`) instead of generic `Exception`, giving callers structured error handling

### Fixed
- **AES-GCM Detached Decryption**: Corrected the P/Invoke signature for `crypto_aead_aes256gcm_decrypt_detached_afternm` in `Sodium.cs` — removed the erroneous `out ulong mlen_p` second parameter that does not exist in this libsodium entry point, which was causing all AES-GCM detached decryption to fail
- **MessageSigning Verification**: Fixed reversed argument order in `Sodium.SignVerifyDetached()` call inside `MessageSigning.VerifyObject<T>()` — signature and message bytes were swapped, causing all signature verification to fail
- **Session File Integrity**: `EncryptAndSaveSessionAsync` now checks the return value of `StoreKeyAsync` and removes the orphaned session file if the encryption key cannot be persisted

### Security
- **Argon2id Password Hardening**: The Argon2id KDF (64 MB memory, 2 iterations) is orders of magnitude more resistant to GPU/ASIC brute-force attacks than the previous HKDF-with-fixed-salt approach
- **Group Replay Attack Prevention**: Each `GroupSession` maintains per-sender message ID sets; replayed or duplicated ciphertexts are silently dropped before decryption is attempted
- **Post-Removal Forward Secrecy**: Removing a group member immediately generates a new cryptographically independent chain key; the removed member's previously held key material cannot decrypt any subsequent message
- **Chat Replay Attack Prevention**: `ChatSession` rejects message-ID duplicates within a 500-message sliding window, preventing replay of captured ciphertexts
- **Encrypted Device Persistence**: Linked-device lists are stored with AES-GCM authenticated encryption; any tampered or corrupted file is rejected at load time

## [2.5.1] - 2025-12-22

### Added
- **Comprehensive Mailbox Transport Documentation**: New complete guide explaining the mailbox transport system architecture, usage patterns, and integration (Documentation/Mailbox-Transport-Guide.md)
- **Detailed Message Flow Diagrams**: Mermaid sequence diagrams showing complete message sending and receiving flows through all layers (Documentation/Message-Flow-Sequence.md)
- **Enhanced XML Documentation**: Improved code documentation for transport implementations with implementation guidance and usage examples

### Changed
- **LICENSE CHANGE**: Changed from MIT License to GNU Affero General Public License v3.0 (AGPL-3.0) - Network use requires source disclosure
- **Refactored Transport Polling Logic**: Extracted duplicate polling code from HttpMailboxTransport and InMemoryMailboxTransport into BaseMailboxTransport helper method, reducing code duplication by ~120 lines
- **Clarified WebRTC Status**: Updated README and CHANGELOG to clearly indicate WebRTC is under development (stub only) and planned for v3.0, not production-ready in v2.5
- **Improved README**: Added dedicated "Mailbox Transport System" section with practical code examples and architecture overview

### Documentation
- Added complete mailbox transport system guide with architecture overview, usage examples, best practices, and troubleshooting
- Added Mermaid sequence diagrams for complete message flow visualization
- Enhanced transport implementation XML documentation with guidance for custom transport development
- Clarified WebRTC transport status across all documentation
- Added "Future Roadmap" section to README with planned features

### Fixed
- Eliminated duplicate polling logic between transport implementations (DRY principle)
- Improved code maintainability through shared helper methods

## [2.5.0] - 2025-8-24

### Added
- **Feature Flags System**: Gradual rollout and configuration of new capabilities
- **Message Batching**: Efficient bulk messaging with configurable compression levels
- **Post-Quantum Cryptography Preparation**: Interface definitions and hybrid mode support for quantum-resistant algorithms (Kyber1024, Dilithium)
- **Enterprise Monitoring & Diagnostics**: Built-in health monitoring, metrics collection, and diagnostic capabilities
- **Connection Pooling**: Optimized connection management with configurable pool sizes and load balancing
- **Advanced Key Rotation**: Sophisticated rotation policies with time-based, usage-based, and risk-based triggers
- **Session Backup Management**: Automated backup and recovery capabilities for session data
- **Resilience Manager**: Automatic failover, retry policies, and connection restoration
- **Async Message Streams**: IAsyncEnumerable support for reactive programming patterns
- **Advanced Group Management**: Granular permissions system with fine-grained member control
- **Compression Support**: Multiple compression levels (None, Fast, Balanced, Maximum) for message batching
- **Network Quality Monitoring**: Real-time network quality assessment for WebRTC connections
- **Group Statistics**: Comprehensive analytics and statistics for group sessions
- **Group Invitations**: Enhanced invitation system with expiration and validation
- **Message Priority System**: Priority-based message handling and delivery
- **Enhanced Security Policies**: Expanded security policy options with quantum-readiness preparation

### Changed
- Enhanced `LibEmiddleClientOptions` with new configuration sections for advanced features
- Improved `TransportType` enum to include WebRTC support
- Extended `MemberRole` and `GroupMember` with advanced permission capabilities
- Updated session management to support backup and recovery operations
- Enhanced error handling and logging throughout the system
- Improved performance optimizations for high-throughput scenarios

### Fixed
- Improved memory management in long-running sessions
- Enhanced thread safety in multi-device scenarios
- Better handling of network connectivity issues
- Optimized key rotation timing and coordination
- Improved group synchronization reliability

### Security
- **Hybrid Cryptography Support**: Preparation for classical + post-quantum cryptographic combinations
- **Enhanced Key Rotation**: More sophisticated rotation strategies with configurable policies
- **Improved Forward Secrecy**: Better key isolation and cleanup procedures
- **Quantum-Resistant Preparation**: Infrastructure for future post-quantum algorithm integration
- **Advanced Authentication**: Enhanced device and session authentication mechanisms
- **Security Monitoring**: Real-time security event monitoring and alerting capabilities

### Performance
- **Connection Pooling**: Significant performance improvements for high-throughput scenarios
- **Message Batching**: Reduced network overhead through intelligent message batching and compression
- **Optimized Memory Usage**: Better memory management and reduced allocations
- **Parallel Processing**: Enhanced parallel processing capabilities for concurrent operations
- **Efficient Serialization**: Improved serialization performance for large messages and batches

### Documentation
- Added comprehensive sequence diagrams for all major operations
- Enhanced technical documentation with detailed architecture descriptions
- Added Mermaid diagrams for visual protocol flow representation
- Expanded API documentation with v2.5 feature coverage
- Updated migration guide for v2.0 to v2.5 transition
- **NEW**: Added complete Mailbox Transport System guide (Documentation/Mailbox-Transport-Guide.md)
- **NEW**: Added detailed message flow sequence diagrams (Documentation/Message-Flow-Sequence.md)

## [2.0.0] - 2025-6-9

### Added
- Complete architectural rewrite with improved separation of concerns
- New `LibEmiddleClient` API for simplified end-to-end encryption
- Comprehensive abstractions layer with interfaces for all major components
- New domain models with better encapsulation and validation
- Advanced session management with persistence capabilities
- Multi-device support with device linking and synchronization
- Group messaging with enhanced security features
- Improved key management with rotation strategies
- Protocol adapters for X3DH and Double Ratchet
- Enhanced transport layer with multiple transport options
- Comprehensive test suite with over 90% coverage
- Advanced error recovery mechanisms
- Performance optimizations for large groups and high-throughput scenarios

### Changed
- **BREAKING**: Complete API redesign - not backward compatible with v1.x
- **BREAKING**: Protocol version updated to 2.0
- **BREAKING**: Database schema changes require migration
- Improved cryptographic implementations with better security
- Enhanced logging and debugging capabilities
- Better memory management and secure memory handling
- Modernized codebase with latest C# features and patterns

### Removed
- **BREAKING**: Legacy v1.x API methods and classes
- **BREAKING**: Old session persistence format
- **BREAKING**: Deprecated cryptographic methods

### Fixed
- Multiple security vulnerabilities identified in v1.x
- Memory leaks in long-running sessions
- Race conditions in multi-threaded scenarios
- Key rotation edge cases
- Group membership synchronization issues

### Security
- Enhanced key derivation functions
- Improved forward secrecy guarantees
- Better protection against timing attacks
- Strengthened group key management
- Enhanced device authentication mechanisms

## [1.0.0] - 2024-12-29 (Legacy)

### Added
- Initial release of LibEmiddle
- Basic X3DH key exchange implementation
- Double Ratchet protocol for forward secrecy
- Group messaging capabilities
- Device management features
- WebSocket transport support
- Basic session persistence

### Security
- End-to-end encryption for individual and group messages
- Forward secrecy through Double Ratchet
- Post-compromise security features

---

## Migration Guide

### From v2.0 to v2.5

**✅ BACKWARD COMPATIBLE**: Version 2.5 is backward compatible with v2.0.

New features in v2.5 are **opt-in** through the Feature Flags system:

```csharp
var options = new LibEmiddleClientOptions
{
    // Existing v2.0 configuration works unchanged
    TransportType = TransportType.Http,
    ServerEndpoint = "https://your-server.com",
    
    // New v2.5 features are opt-in
    FeatureFlags = new FeatureFlags
    {
        EnableMessageBatching = true,           // Opt-in to message batching
        EnableDiagnostics = true,              // Opt-in to monitoring
        EnableAdvancedGroupManagement = true,  // Opt-in to enhanced groups
        EnableAsyncMessageStreams = true,      // Opt-in to reactive streams
        EnableWebRTCTransport = true          // Opt-in to WebRTC support
    },
    
    // Configure new optional features
    WebRTCOptions = new WebRTCOptions { /* configuration */ },
    BatchingOptions = new BatchingOptions { /* configuration */ },
    PostQuantumOptions = new PostQuantumOptions { /* configuration */ }
};
```

#### Benefits of Upgrading to v2.5:
- **Performance**: Message batching and connection pooling improvements
- **Monitoring**: Built-in diagnostics and health monitoring
- **Future-Ready**: Post-quantum cryptography preparation
- **Enterprise**: Advanced features for high-scale deployments

#### Note on WebRTC Transport:
WebRTC transport was initially planned for v2.5 but remains under development. The current implementation is a stub for API development only and is **not production-ready**. Full WebRTC support is targeted for v3.0.

### From v1.x to v2.x

**⚠️ BREAKING CHANGES**: Version 2.0 is not backward compatible with v1.x.

#### Key Changes:
1. **API Redesign**: Complete rewrite of public APIs
2. **Protocol Update**: New protocol version with enhanced security
3. **Data Migration**: Existing sessions and keys need migration

#### Migration Steps:
1. **Backup existing data** before upgrading
2. **Review new API documentation** in README.md
3. **Update your code** to use new `LibEmiddleClient` API
4. **Run migration tools** (if available) for existing data
5. **Test thoroughly** in development environment

#### Code Changes Required:
```csharp
// Old v1.x API (deprecated)
var oldClient = new LibEmiddleManager();
await oldClient.InitializeAsync();

// New v2.x API
var options = new LibEmiddleClientOptions
{
    UserId = "user123",
    DeviceId = "device456"
};
var newClient = new LibEmiddleClient(options);
await newClient.InitializeAsync();
```

For detailed migration instructions, see the [Migration Guide](docs/MIGRATION.md).

## Support Policy

| Version | Status | Support Level | End of Life |
|---------|--------|---------------|-------------|
| 2.5.x   | Current | Full support | TBD |
| 2.0.x   | Maintenance | Security fixes and critical bugs | 2025-12-31 |
| 1.x.x   | Legacy  | Security fixes only | 2025-06-30 |

## Links

- [Repository](https://github.com/rbenzing/LibEmiddle)
- [Issues](https://github.com/rbenzing/LibEmiddle/issues)
- [Releases](https://github.com/rbenzing/LibEmiddle/releases)
- [Documentation](README.md)
