# Post-quantum migration: corrlog

## Local implementation update, 5 December 2026

Adds opt-in v2 Ed25519 + ML-DSA-65 receipts requiring both signatures, explicit key bundles, schema, standalone verifier and independent harness. Keeps historic v1 verification. SDK version becomes 0.2.3; review and publish it before downstream consumers.

Validation: Full suite 266 passed before the final extra CLI persistence test; latest focused hybrid suite 10 passed. No production keys changed.

This update supersedes the original implementation status below. It is not a deployed migration or compliance certification.

Reviewed 4 December 2026 at `4ec7f603c4ec359a68613080ef04f36ab87d75af`. This is a source inventory and migration boundary, not a certification or proof of deployed protection. `crypto-inventory.json` records the same scope for automation.

## Current scope

**Signature migration required.** CorrLog records and the independent/offline verifiers require Ed25519. These records are not post-quantum signatures. A dependency update cannot change their schema or key trust.

| Source | Algorithm / dependency | Purpose |
|---|---|---|
| `corrlog_core/__init__.py` | Ed25519 | receipt-signatures |
| `verifier/standalone.py` | Ed25519 | offline-verification |

## Required migration

Introduce a new explicitly versioned signature suite using ML-DSA-65 with Ed25519 as a transition hedge, requiring BOTH verifications for that suite. cryptography supports ML-DSA from 47.0.0; pin and test the chosen supported version. Cover algorithm, key identifiers, contexts and canonical bytes; establish trusted public keys outside the record. Upgrade record schema, standalone verifier, validation harness, all adapters and consumers together. Preserve v1 verification as historical compatibility, distinguish it from post-quantum assurance, reject missing/stripped PQ components for v2. Verify against independent known-answer vectors and review the protocol before enabling new writers.

## Acceptance and rollout

- Prefer standardized ML-KEM-based hybrid key establishment and a separately reviewed ML-DSA signature migration. TLS key exchange, TLS certificate authentication, stored-data encryption and application signatures are separate acceptance gates.
- Readers and trusted keys precede writers. Legacy compatibility must be explicit and cannot satisfy a policy requiring the new suite. Keep historical verification and recovery, with no silent downgrade for upgraded data.
- Record the exact provider, library version, target platform and negotiated algorithms. Passing unit tests or adding a dependency is not proof of production negotiation, interoperability, FIPS validation or compliance.
- Test Windows and Intel/Apple-silicon Mac builds where this component participates in a tracker rollout. Check installed devices, old data, update trust, recovery and rollback before broad deployment.
- Nothing in this branch rotates live keys, changes CI secrets, deploys, or rewrites existing evidence.

## Sources

- [NIST PQC project and standards](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [rustls hybrid key exchange](https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html)
- [OpenSSL 3.5 default groups](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
- [Python cryptography ML-DSA API](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/)
- [Go 1.24 TLS changes](https://go.dev/doc/go1.24)
