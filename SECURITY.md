# Security Policy

X9 (wire protocol **SXP**) is designed as a security-first, capability-native transport and namespace protocol. Encryption, authentication, anti-replay, and content integrity are mandatory primitives rather than optional middleware.

## Security Architecture

### 1. Mandatory Transport Encryption (`Noise_IK`)
- Every direct SXP UDP session is mutually authenticated and encrypted using **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** (via `snow`).
- Initiators authenticate the responder's static X25519 public key in the first flight (0-RTT identity binding), eliminating plaintext downgrade paths and unauthenticated reflection.
- Each datagram carries an authenticated ChaCha20-Poly1305 AEAD tag; tampered or malformed packets are dropped before reaching namespace dispatch.

### 2. Opt-In Multi-Hop E2E Onion Routing (`Noise_N` + `Noise_NNpsk0`)
- For privacy-sensitive traffic, clients can route any SXP frame through an arbitrary sequence of relays (`Client → Relay → … → Exit → … → Relay → Client`) on the same UDP socket.
- **Forward path (`X9ON`):** Each hop is wrapped in an independent 0-RTT **`Noise_N_25519_ChaChaPoly_BLAKE2s`** layer (48 B overhead per hop). Intermediate relays learn only the `circuit_id`, the immediate `next_hop` address, and an opaque ciphertext.
- **Return path (`X9OR`):** The exit node seals responses end-to-end using **`Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`** keyed with a per-circuit 32-byte `reply_key` and bound to `circuit_id` in the Noise prologue, keeping return payloads completely opaque to intermediate relays.

### 3. Anti-Replay Protection (64-Bit RFC 6479 `ReplayWindow`)
- Every encrypted `Noise_IK` transport session enforces a monotonic counter with a **64-bit RFC 6479 sliding `ReplayWindow`** (`crates/sxp-transport`).
- Duplicate, replayed, or out-of-window sequence numbers are rejected in constant time (`O(1)` bitmask check) prior to decryption or state mutation.

### 4. Capability-Based Authorization (208-Byte Ed25519 `CapToken`s + `/sys/revoke`)
- X9 replaces ambient credentials (cookies, bearer JWTs, ACLs) with self-certifying **208-byte Ed25519 `CapToken`s** (`crates/sxp-cap`).
- Tokens bind an issuer `NodeId`, subject `NodeId`, path prefix, bitmask `Rights` (`READ`, `WRITE`, `STREAM`, `EXEC`, `DELEGATE`), SexOS PKU isolation domain, expiration timestamp, and an Ed25519 signature verified strictly (`VerifyingKey::verify_strict`).
- Delegated tokens can only be **monotonically attenuated** (narrower path prefix, subset of rights, earlier or equal expiry).
- Active sessions support immediate revocation via **`/sys/revoke`**, invalidating compromised tokens and their descendant delegations without waiting for expiration.

### 5. Content Integrity & NAT Discovery (BLAKE3 & Ed25519 STUN)
- Immutable blobs (`hash://blake3:<64-hex>`) are addressed by their 256-bit **BLAKE3** digest (`crates/sxp-blob`) and verified before delivery or disk commit.
- STUN reflexive address discovery (`X9NP`) binds a caller-chosen nonce and responder `NodeId` under a strict Ed25519 signature (`VerifyingKey::verify_strict`), preventing forged reflexive endpoint injection.

### 6. Adversarial Testing & Fuzzing
- The workspace includes **26,000+ adversarial fuzz and property tests** exercising malformed wire frames, truncated headers, compressed-payload expansion bounds, replay window edge cases, forged/attenuated `CapToken`s, tampered onion layers, and invalid STUN signatures.
- Core protocol crates (`sxp-wire`, `sxp-cap`, `sxp-ui`, `sxp-ns`, `sxp-sexos`) are `#![no_std]` and enforce zero-panic, bounds-checked parsing on untrusted wire input.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `main` (`0.1.x`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a cryptographic flaw, memory/panic bug on untrusted wire input, capability bypass, or transport/onion vulnerability:

1. Use [GitHub Security Advisories](https://github.com/xirtus/x9/security/advisories/new) on `xirtus/x9` to open a private report.
2. Include:
   - Affected crate(s) and commit SHA.
   - A clear description of the vulnerability and security impact.
   - A minimal reproduction (unit test, packet hex, or CLI invocation).
3. We aim to acknowledge reports within **48 hours** and provide a remediation timeline or patch within **7 days** for critical issues.

Responsible disclosure is appreciated; please allow reasonable time for a fix and coordinated release before public disclosure.
