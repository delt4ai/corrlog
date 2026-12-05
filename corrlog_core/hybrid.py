"""Versioned two-signature suite. Both independent signatures are mandatory.

This is an application wire format, not a new signature primitive or a FIPS
validation claim. The v1 Ed25519 format is unchanged. Public bundles must be
provisioned through a trusted channel; an embedded bundle establishes no trust.
"""

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

SUITE = "Ed25519+ML-DSA-65"
PUBLIC_PREFIX = "ch2."
SECRET_PREFIX = "ch2s."
DOMAIN = b"corrlog/acr-hybrid/v2\0"
PUBLIC_BYTES = 32 + 1952
SIGNATURE_BYTES = 64 + 3309


@dataclass(frozen=True, eq=False)
class HybridPublicKey:
    classical: ed25519.Ed25519PublicKey
    post_quantum: MLDSA65PublicKey

    def public_bytes(self, encoding, format):
        if encoding != serialization.Encoding.Raw or format != serialization.PublicFormat.Raw:
            raise ValueError("hybrid public keys use the versioned raw bundle")
        return self.classical.public_bytes_raw() + self.post_quantum.public_bytes_raw()

    def __eq__(self, other):
        return isinstance(other, HybridPublicKey) and self.classical.public_bytes_raw() == other.classical.public_bytes_raw() and self.post_quantum.public_bytes_raw() == other.post_quantum.public_bytes_raw()

    def verify(self, signature: bytes, data: bytes) -> None:
        if len(signature) != SIGNATURE_BYTES:
            raise InvalidSignature("both signatures are required")
        self.classical.verify(signature[:64], DOMAIN + data)
        self.post_quantum.verify(signature[64:], DOMAIN + data)

    @classmethod
    def from_public_bytes(cls, raw: bytes):
        if len(raw) != PUBLIC_BYTES:
            raise ValueError("invalid hybrid public bundle length")
        return cls(ed25519.Ed25519PublicKey.from_public_bytes(raw[:32]),
                   MLDSA65PublicKey.from_public_bytes(raw[32:]))


@dataclass(frozen=True, repr=False)
class HybridPrivateKey:
    classical: ed25519.Ed25519PrivateKey
    post_quantum: MLDSA65PrivateKey

    @classmethod
    def generate(cls):
        return cls(ed25519.Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed_bytes(cls, raw: bytes):
        if len(raw) != 64:
            raise ValueError("hybrid private bundle requires two independent 32-byte seeds")
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32]),
                   MLDSA65PrivateKey.from_seed_bytes(raw[32:]))

    def private_bytes_raw(self):
        return self.classical.private_bytes_raw() + self.post_quantum.private_bytes_raw()

    def public_key(self):
        return HybridPublicKey(self.classical.public_key(), self.post_quantum.public_key())

    def sign(self, data: bytes) -> bytes:
        message = DOMAIN + data
        return self.classical.sign(message) + self.post_quantum.sign(message)
