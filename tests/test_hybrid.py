"""Two independent signatures, independent canonicalizer, explicit trusted bundle."""
import base64
import copy

import pytest

import corrlog_core as core
from corrlog_core.hybrid import DOMAIN, HybridPrivateKey, HybridPublicKey
from verifier import standalone
from validation.harness import independent_verifier


def pair():
    return core.generate_keypair(algorithm=core.HYBRID_SUITE)


def make(private):
    return core.record(agent_id="test", action_type="approve", private_key=private,
                       action_args={"amount": 123, "team": "İzmir"})


def test_both_implementations_accept_the_new_suite_and_historical_suite():
    for private, public in [pair(), core.generate_keypair()]:
        record = make(private)
        assert core.verify_trusted(record, public)
        assert standalone.verify_record(record, public)[0]
        assert independent_verifier.verify_record(record, public)[0]
        restored = core.load_public_key(core.public_key_b64url(public))
        assert core.verify_trusted(record, restored)
        assert core.verify_trusted(make(core.load_private_key(core.private_key_seed(private))), public)


@pytest.mark.parametrize("offset", [0, 63, 64, 3372])
def test_corrupting_either_signature_is_refused(offset):
    private, public = pair()
    record = make(private)
    signature = bytearray(base64.urlsafe_b64decode(record["signature"]["sig"] + "=="))
    signature[offset] ^= 1
    record["signature"]["sig"] = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    assert not core.verify_trusted(record, public)
    assert not standalone.verify_record(record, public)[0]


def test_substitution_downgrade_and_relabelled_legacy_records_are_refused():
    private, public = pair()
    other, other_public = pair()
    record = make(private)
    for wrong in [other_public,
                  HybridPublicKey(public.classical, other_public.post_quantum),
                  HybridPublicKey(other_public.classical, public.post_quantum), public.classical]:
        assert not core.verify_trusted(record, wrong)
        assert not standalone.verify_record(record, wrong)[0]
    old = make(private.classical)
    assert not core.verify_trusted(old, public)
    assert not standalone.verify_record(old, public)[0]
    bad = copy.deepcopy(record)
    bad["signature"]["alg"] = "Ed25519"
    bad["signature"].pop("version")
    raw = base64.urlsafe_b64decode(bad["signature"]["sig"] + "==")
    bad["signature"]["sig"] = base64.urlsafe_b64encode(raw[:64]).decode().rstrip("=")
    bad["signature"]["publicKey"] = core.public_key_b64url(public.classical)
    bad["agent"]["publicKey"] = bad["signature"]["publicKey"]
    assert not core.verify_trusted(bad, public.classical)
    assert not standalone.verify_record(bad, public.classical)[0]


def test_version_context_and_payload_are_bound():
    private, public = pair()
    record = make(private)
    for field, value in [("version", 1), ("alg", "ML-DSA-65"), ("canonicalization", "JSON")]:
        bad = copy.deepcopy(record)
        bad["signature"][field] = value
        assert not core.verify_trusted(bad, public)
        assert not standalone.verify_record(bad, public)[0]
    bad = copy.deepcopy(record)
    bad["action"]["target"] = "someone-else"
    assert not core.verify_trusted(bad, public)
    assert not standalone.verify_record(bad, public)[0]
    # Verifies FIPS primitives directly, not just through the composite adapter.
    sig = base64.urlsafe_b64decode(record["signature"]["sig"] + "==")
    payload = copy.deepcopy(record)
    payload["signature"]["sig"] = ""
    message = DOMAIN + standalone.canonical_bytes(payload)
    public.classical.verify(sig[:64], message)
    public.post_quantum.verify(sig[64:], message)


def test_hybrid_correction_chain_and_checkpoint():
    private, public = pair()
    first = make(private)
    second = core.retract(prior_record=first, reason="corrected", agent_id="test",
                          private_key=private, fix_type="noop", trigger="supersede")
    checkpoint = core.chain_checkpoint([first, second])
    assert core.verify_chain([first, second], public, checkpoint=checkpoint)
    assert standalone.verify_chain([first, second], public, checkpoint=checkpoint)[0]
    assert not core.verify_chain([first], public, checkpoint=checkpoint)


def test_private_bundle_is_strict_and_public_data_cannot_be_a_signing_key():
    private, public = pair()
    assert not core.is_signing_key(public)
    assert not core.is_verification_key(private)
    for bad in ["ch2s.", core.private_key_seed(private) + "=", core.public_key_b64url(public)]:
        with pytest.raises(ValueError):
            core.load_private_key(bad)
    with pytest.raises(ValueError):
        core.generate_keypair(algorithm="unknown")
    assert not core.verify_trusted(make(private), None)


def test_hook_keeps_its_hybrid_key_and_never_silently_migrates_an_existing_key(tmp_path, monkeypatch, capsys):
    from corrlog_claude_code.cli import _load_or_create_key
    path = str(tmp_path / "key")
    monkeypatch.setenv("CORRLOG_SIGNING_SUITE", "hybrid")
    private = _load_or_create_key(path)
    assert isinstance(private, HybridPrivateKey)
    assert _load_or_create_key(path).public_key() == private.public_key()
    before = (tmp_path / "key").read_bytes()
    monkeypatch.setenv("CORRLOG_SIGNING_SUITE", "Ed25519")
    with pytest.raises(ValueError, match="explicit rotation"):
        _load_or_create_key(path)
    assert (tmp_path / "key").read_bytes() == before
    assert capsys.readouterr().out == ""
