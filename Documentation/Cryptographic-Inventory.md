# Cryptographic Inventory and Post-Quantum Status

This document lists every place LibEmiddle uses cryptography, what protects it today, and
what would break it if a cryptographically relevant quantum computer existed. It is the
inventory step that post-quantum migration guidance (including NSA's CNSA 2.0) asks for
first, and it records the design decisions behind the hybrid cipher suite.

Keep it current: any change that adds, removes or changes an algorithm belongs here.

## Summary

| Property | Classical mode (default) | Hybrid mode |
|---|---|---|
| Recorded traffic safe from a future quantum computer | No | Yes, for 1:1 sessions |
| Key agreement | X25519 | X25519 **and** ML-KEM-1024 |
| Prekey signatures | Ed25519 | Ed25519 **and** ML-DSA-87 |
| Session key derivation | HKDF-SHA-256 | HKDF-SHA-512 |
| Message encryption | AES-256-GCM | AES-256-GCM |
| Message header | Authenticated with the ciphertext | Authenticated with the ciphertext |

Hybrid mode is selected with `KeyExchangeMode.Hybrid`. It is not the default because it
needs ML-KEM and ML-DSA from the operating system and only interoperates with other
hybrid clients.

**Hybrid mode is not a claim of CNSA 2.0 compliance.** It uses the CNSA 2.0 parameter sets
(ML-KEM-1024, ML-DSA-87, AES-256, SHA-512) where it uses post-quantum algorithms at all,
but the gaps listed under [What is not yet quantum-resistant](#what-is-not-yet-quantum-resistant)
remain, and libsodium is not a FIPS 140 validated module.

## Cipher suites

A client uses exactly one cipher suite, fixed by its `KeyExchangeMode`. It publishes key
bundles for that suite, starts sessions only with bundles of that suite, and accepts
handshakes only of that suite. Nothing is negotiated.

| `CipherSuite` | Wire value | Selected by |
|---|---|---|
| `Classical` | 0 (field omitted) | `KeyExchangeMode.Classical` |
| `HybridMlKem1024MlDsa87` | 1 | `KeyExchangeMode.Hybrid` |

`KeyExchangeMode.PostQuantum` (no classical component) and `EnablePostQuantumFallback` are
not implemented. A client configured with either refuses to start.

## Inventory

"Quantum-vulnerable" means an adversary with a cryptographically relevant quantum computer
could break it. For key agreement that includes traffic recorded today and decrypted later.
For signatures it only matters once such a computer exists, because a signature cannot be
forged retroactively.

### Key agreement

| Use | Algorithm | Where | Status |
|---|---|---|---|
| 1:1 handshake, classical suite | X25519 (three or four exchanges) | `Protocol/X3DHProtocol.cs` | Quantum-vulnerable |
| 1:1 handshake, hybrid suite | X25519 + ML-KEM-1024 (FIPS 203) | `Protocol/X3DHProtocol.cs` | Quantum-resistant |
| Double Ratchet DH steps, both suites | X25519 | `Protocol/DoubleRatchetProtocol.cs` | See note 1 |
| Device linking | X25519, static keys | `MultiDevice/DeviceLinkingService.cs` | Quantum-vulnerable |

Note 1. In the hybrid suite the ratchet's root key descends from the hybrid handshake
secret, so recorded traffic stays protected even though the ratchet steps are X25519. What
the X25519 ratchet does not give is recovery from a key compromise against a quantum-capable
attacker: someone who steals session keys and can also break X25519 can follow the session
afterwards. Fixing that needs a post-quantum ratchet.

### Signatures

| Use | Algorithm | Where | Status |
|---|---|---|---|
| Prekey bundle, classical suite | Ed25519 | `Protocol/X3DHProtocol.cs` | Quantum-vulnerable |
| Prekey bundle, hybrid suite | Ed25519 + ML-DSA-87 (FIPS 204), both required | `Protocol/X3DHProtocol.cs` | Quantum-resistant |
| Group messages and sender-key distribution | Ed25519 | `Messaging/Group/` | Quantum-vulnerable |
| Device linking, revocation and sync | Ed25519 | `MultiDevice/` | Quantum-vulnerable |
| Transport message signing | Ed25519 | `Messaging/Transport/MessageSigning.cs` | Quantum-vulnerable |

### Symmetric encryption

AES-256 retains roughly 128 bits of security against Grover's algorithm and is the
CNSA 2.0 symmetric algorithm.

| Use | Algorithm | Where |
|---|---|---|
| 1:1 messages | AES-256-GCM, 96-bit nonce, 128-bit tag; the message header is the associated data | `Crypto/AES.cs`, `Protocol/MessageHeaderEncoding.cs` |
| Group messages | AES-256-GCM | `Messaging/Group/GroupSession.Messaging.cs` |
| Stored keys and sessions | AES-256-GCM, 96-bit random nonce for every write; each session file has its own key | `KeyManagement/KeyStorage.cs`, `Sessions/SessionPersistenceManager.cs` |

### Key derivation and hashing

CNSA 2.0 requires SHA-384 or SHA-512. SHA-256 is not broken by a quantum computer, but it
is outside the suite.

| Use | Algorithm | Where | CNSA 2.0 |
|---|---|---|---|
| Handshake and ratchet, classical suite | HKDF-SHA-256 | `Core/Sodium.cs` | No |
| Handshake and ratchet, hybrid suite | HKDF-SHA-512; SHA-512 transcript hash | `Protocol/RatchetKdf.cs`, `Protocol/HybridHandshakeTranscript.cs` | Yes |
| Group sender-key chains, both suites | HKDF-SHA-256 | `Messaging/Group/` | No |
| Nonce derivation | HKDF-SHA-256 | `Crypto/Nonce.cs` | No |
| Replay-protection message IDs | SHA-256 (not a secret) | `Messaging/Chat/ChatSession.cs` | No |
| Session identifier | SHA-256 over both identity keys and the initiator's ephemeral key (not a secret) | `Protocol/HandshakeSessionId.cs` | No |
| Identity fingerprint | SHA-512 | `X3DHPublicBundle.ComputeIdentityFingerprint` | Yes |
| Keys from passwords | Argon2id | `Core/Sodium.cs` | Not covered by CNSA |

### Key storage at rest

| Platform | Protection of the key-wrapping keys |
|---|---|
| Windows | DPAPI, current user |
| Others | AES-256-GCM under a random master key in `~/.libemiddle/master.key` (owner-only) |

The non-Windows scheme gives the same guarantee as an SSH private key file: it is as strong
as the file's owner-only permissions. It replaces a key derived from the machine name and
user name, which anyone holding the files could recompute. Data written by the old scheme
is still readable and is re-protected the first time it is read.

A client's own prekeys (signed prekey, ML-KEM prekey and one-time prekeys) are kept in key
storage so that they survive a restart. A one-time prekey's private key is destroyed as soon
as it has been used, in memory and at rest.

The published bundle is replaced when it is 6 days old. A replaced bundle's private keys are
kept until 14 days after the bundle was created, because a handshake made against it may
still be delivered until then (a peer accepts a bundle for 7 days, and a message may wait in
a mailbox for 7), and are then destroyed. Until they are, someone who obtains them and has
recorded a handshake that used no one-time prekey can recover that handshake's session key.

### Transport

TLS is provided by .NET's `HttpClient` and `ClientWebSocket` with operating system
defaults. The library does not set a minimum TLS version or choose key exchange groups, and
option validation accepts `http` and `ws` endpoints. Message content is end-to-end
encrypted regardless, but routing metadata relies on whatever TLS the platform negotiates.

### Randomness

libsodium `randombytes_buf` for keys and nonces; .NET `RandomNumberGenerator` for prekey
identifiers.

### Cryptographic libraries

| Library | Used for | FIPS 140 validated |
|---|---|---|
| libsodium 1.0.22 | X25519, Ed25519, AES-256-GCM, HKDF, Argon2id, randomness | No |
| Operating system (Windows CNG, or OpenSSL 3.5+) through .NET `MLKem` / `MLDsa` | ML-KEM, ML-DSA | Depends on the platform's module |
| .NET base class library | SHA-256 and SHA-512 hashing, DPAPI | Depends on the platform's module |

ML-KEM and ML-DSA are called from one file, `Crypto/PostQuantum/PostQuantumPrimitives.cs`.
On .NET 8 the types come from the `Microsoft.Bcl.Cryptography` package; from .NET 10 they
are in the base class library.

## How the hybrid handshake works

It follows Signal's PQXDH design.

1. **Bundle.** The responder publishes its Ed25519 identity key, ML-DSA-87 identity key,
   signed X25519 prekey, signed ML-KEM-1024 prekey and unsigned one-time X25519 prekeys.
2. **Bundle signatures.** Both identity keys sign one transcript: a domain label, the suite,
   the protocol version, both identity keys, both prekeys with their identifiers, and the
   creation time. Both signatures must verify.
3. **Key agreement.** The initiator performs the X3DH exchanges and encapsulates to the
   ML-KEM-1024 prekey. The key derivation input is `0xFF×32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ KEM secret`.
4. **Session key.** HKDF-SHA-512 over that input. The `info` parameter is a domain label,
   the suite, and a SHA-512 hash of every public value in the handshake.
5. **Ratchet.** The Double Ratchet runs with HKDF-SHA-512 and suite-specific labels.

Every signed or hashed field is length-prefixed (`Core/CanonicalEncoding.cs`).

## Design decisions

**Hybrid, not ML-KEM alone.** ML-KEM is new and its implementations are newer. Combining it
with X25519 means a flaw in either one alone does not expose a session. Signal (PQXDH) and
Apple (PQ3) made the same choice. CNSA 2.0 names ML-KEM-1024 on its own and does not
require a hybrid; whether a hybrid is acceptable for a particular system is a question for
whoever accredits it.

**Only the CNSA 2.0 parameter sets.** The session suite is fixed at ML-KEM-1024 and
ML-DSA-87 and cannot be configured down.

**No negotiation and no fallback.** A client that would accept either suite can be talked
down to the weaker one by whoever controls the network or the key server. One suite per
client removes the attack instead of trying to detect it. The cost is that a deployment
moves to hybrid mode together.

**Everything in the handshake is bound to the key.** The suite, version and all public
values are signed in the bundle and hashed into the session key. Tampering produces keys
that do not match, so the first message fails to decrypt.

**Operating system cryptography for the new algorithms.** libsodium does not have them: as
of 1.0.22 it provides ML-KEM-768, but not ML-KEM-1024 and no ML-DSA.
The operating system's implementations are maintained by the platform vendor and are the
route to a validated module. The cost is availability: hybrid mode needs a recent
Windows 11 or Windows Server 2025 build, or OpenSSL 3.5 or later, and the client refuses to
start in hybrid mode elsewhere.

**Message headers are authenticated, in both suites.** A message's session identifier,
ratchet key, message number, previous chain length, timestamp and message ID are passed to
AES-GCM as associated data, so a header changed in transit makes the message fail. The
session identifier is derived from both parties' identity keys and the initiator's ephemeral
key, which ties every message to the handshake that created its session. This is what
protocol 3.0 changed; protocol 2 sent the header unauthenticated.

**Private keys as seeds.** ML-KEM and ML-DSA private keys are stored in the compact seed
form the FIPS standards define (64 and 32 bytes).

## What is not yet quantum-resistant

In the order they should be addressed:

1. **Signatures outside the handshake.** Group messages, sender-key distribution, device
   linking, revocation, sync and transport signing are Ed25519 only. Moving them to ML-DSA-87
   adds 4,627 bytes per signature and needs each sender's ML-DSA key to be distributed.
2. **Initiator authentication.** The party starting a session is authenticated by X25519
   only, so the responder has no post-quantum assurance of who it is talking to.
3. **Verifying the ML-DSA identity.** A peer's ML-DSA key is only as trustworthy as the
   bundle it arrived in until the application compares `ComputeIdentityFingerprint()` out
   of band. Comparing only the Ed25519 key leaves the ML-DSA key unauthenticated.
4. **Post-quantum ratchet.** See note 1 above.
5. **One-time ML-KEM prekeys.** The ML-KEM prekey is reused for every handshake until it
   is rotated (bundles older than seven days are rejected). One-time ML-KEM prekeys would
   limit what a later compromise of that key exposes.
6. **Group key distribution.** Group content is protected by symmetric sender keys, so it
   is as safe as the channel that delivered the `SenderKeyDistributionMessage`. Deliver it
   over hybrid 1:1 sessions to get quantum resistance for group content.
7. **Device linking** uses X25519 only.
8. **SHA-256** remains in the group chains, nonce derivation and the classical suite.
9. **Transport policy.** No minimum TLS version is enforced.
10. **Release signing.** Release artifacts carry Sigstore build provenance, which uses
    ECDSA and is not quantum-resistant. The packages are not signed with a publisher
    certificate.
11. **Validated module.** libsodium is not FIPS 140 validated.

## Checking the claims

- `HybridKeyExchangeTests`: the handshake, tampering with every bundle field, downgrade
  attempts in both directions, and suite separation in the ratchet.
- `KeyExchangePolicyTests`: unimplemented modes stop the client from starting.
- `MessageHeaderAuthenticationTests`: every header field, in both suites.
- `ClientKeyExchangeTests`: two clients establishing a session from a published bundle,
  across a restart, with repeated and wrong-version handshakes.
- `PostQuantumCryptoTests`: ML-KEM and ML-DSA round trips and rejection of bad input.
- `HkdfSha512Tests`: HKDF-SHA-512 against an independent implementation and a known answer.

These tests are skipped where the platform lacks ML-KEM and ML-DSA. Set
`LIBEMIDDLE_REQUIRE_PQC=1` to make that a failure instead of a skip.
