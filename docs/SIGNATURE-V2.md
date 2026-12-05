# Hybrid signature wire format (application v2)

This is a proposed CorrLog application format using the existing Ed25519 and FIPS 204 ML-DSA-65 primitives. It is not a new standardized composite-signature algorithm or a FIPS module-validation claim. Review this format before enabling writers.

- Suite: `Ed25519+ML-DSA-65`, signature `version: 2`, canonicalization `RFC8785`.
- Public bundle: `ch2.` followed by canonical unpadded base64url of `Ed25519 public key (32 bytes) || ML-DSA-65 public key (1952 bytes)`.
- Secret bundle: `ch2s.` followed by canonical unpadded base64url of two independently generated 32-byte seeds, Ed25519 first. Never publish or log this value.
- To sign, set `signature.sig` to the empty string and canonicalize the entire record. Both primitives sign `b"corrlog/acr-hybrid/v2\0" || canonical_record`. ML-DSA uses pure mode with the empty FIPS context; the application domain is inside the signed bytes.
- Signature: unpadded base64url of the 64-byte Ed25519 signature followed by the 3309-byte ML-DSA-65 signature. BOTH are mandatory. The suite, version, key bundle, identifier and all record fields are signed.
- A trusted verifier receives the complete public bundle independently. It never turns an embedded key into a trust anchor. Passing only the Ed25519 half cannot verify a v2 record, and a v2 trust bundle cannot accept a v1 record.
- `acr-v1.json` and historical Ed25519 verification are unchanged. New writers are explicitly selected through `generate_keypair(algorithm=HYBRID_SUITE)`. `load_private_key` and `load_public_key` distinguish the versioned bundles without guessing or truncating.

`verifier/standalone.py` uses an independent RFC 8785 implementation and direct primitive verification. Keep both schema files with it. The independent validation harness also supports v2. The hook can opt into fresh hybrid keys with `CORRLOG_SIGNING_SUITE=hybrid`; it refuses a different existing key rather than rotating or falling back silently.

Tests cover both signature halves, key substitution, changing the body/version/context, downgrade attempts, secret reload and correction-chain checkpoints. Historical vectors remain part of the full suite.

Release order: review and merge CorrLog, publish 0.2.3 through the existing reviewed release/tag workflow, upgrade verifiers and trusted bundles, then enable new writers. Consumers depend on 0.2.3. No release/tag/key rotation is performed by this branch. The SDK default remains the legacy suite for caller compatibility; workflow-core and evidence-pack explicitly select the new suite for new keys.
