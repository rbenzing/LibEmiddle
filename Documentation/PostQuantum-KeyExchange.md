# Hybrid Post-Quantum Key Exchange

This is the handshake a client performs in `KeyExchangeMode.Hybrid`. It follows Signal's
PQXDH design: the X25519 exchanges of X3DH are kept and an ML-KEM-1024 shared secret is
added, so the session key stays secret unless both are broken.

Both parties must be in hybrid mode. A classical client cannot verify a hybrid bundle, and
a hybrid client refuses a classical one; nothing is negotiated.

See [Cryptographic-Inventory.md](Cryptographic-Inventory.md) for what hybrid mode does not
cover and for the reasoning behind the design.

```mermaid
sequenceDiagram
    participant Alice as Alice (initiator)
    participant Server as Key server / transport
    participant Bob as Bob (responder)

    Note over Bob: Long-term identity: Ed25519 key and ML-DSA-87 key

    Bob->>Bob: Generate signed X25519 prekey, ML-KEM-1024 prekey, one-time X25519 prekeys
    Bob->>Bob: Sign transcript (suite, version, both identity keys, both prekeys, time) with Ed25519 and with ML-DSA-87
    Bob->>Server: Upload hybrid key bundle

    Alice->>Server: Fetch Bob's bundle
    Server->>Alice: Hybrid key bundle
    Alice->>Alice: Refuse unless the bundle is hybrid and both signatures verify
    Alice->>Alice: X25519 exchanges (DH1, DH2, DH3, optional DH4)
    Alice->>Alice: Encapsulate to Bob's ML-KEM-1024 prekey, giving a ciphertext and a secret
    Alice->>Alice: Session key = HKDF-SHA-512(DH outputs and ML-KEM secret, info = suite and hash of the whole handshake)

    Alice->>Server: Key exchange message (identity key, ephemeral key, prekey IDs, ML-KEM ciphertext)
    Server->>Bob: Key exchange message

    Bob->>Bob: Refuse unless the message is hybrid and names his current prekeys
    Bob->>Bob: Same X25519 exchanges, then decapsulate the ML-KEM ciphertext
    Bob->>Bob: Derive the same session key

    Note over Alice, Bob: Double Ratchet starts from the session key, using HKDF-SHA-512

    Alice->>Bob: First encrypted message
    Note over Bob: If anything in the handshake was altered in transit, the keys differ and this message fails to decrypt
```

## What each side checks

| Check | Where | Why |
|---|---|---|
| Bundle's suite equals the client's suite | `X3DHProtocol.ValidateKeyBundleAsync` | Prevents a session at a weaker suite than configured |
| Bundle's protocol version is supported and meets the configured minimum | `X3DHProtocol.ValidateKeyBundleAsync` | The version is signed in a hybrid bundle |
| Ed25519 **and** ML-DSA-87 signatures over the bundle transcript | `X3DHProtocol.ValidateKeyBundleAsync` | An attacker must forge both to substitute a prekey |
| ML-KEM-1024 prekey is well formed | `PostQuantumPrimitives.ValidateKemPublicKey` | FIPS 203 encapsulation key check |
| Handshake's suite equals the client's suite | `X3DHProtocol.EstablishSessionAsReceiverAsync` | A hybrid client never completes a classical handshake |
| Prekey identifiers match the responder's current bundle | `X3DHProtocol.EstablishSessionAsReceiverAsync` | The handshake must be for keys the responder still holds |

ML-KEM does not report a tampered ciphertext; it returns a different secret. The handshake
therefore has no explicit "ciphertext was valid" step. A wrong secret gives a wrong session
key, and the first message fails authentication.

## Sizes

| Item | Bytes |
|---|---|
| ML-KEM-1024 prekey (in the bundle) | 1,568 |
| ML-DSA-87 identity key (in the bundle) | 2,592 |
| ML-DSA-87 signature (in the bundle) | 4,627 |
| ML-KEM-1024 ciphertext (in the key exchange message) | 1,568 |

A hybrid bundle is roughly 9 KB larger than a classical one and a key exchange message
roughly 1.6 KB larger. Messages after the handshake are the same size in both modes.
