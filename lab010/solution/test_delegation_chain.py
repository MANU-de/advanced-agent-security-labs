"""Adversarial chain tests; the same suite is shipped for starter and solution."""
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .delegation_chain import (
    Delegation, SignedDelegation, sign_delegation,
    delegation_digest, verify_chain,
)

NOW = 1_800_000_000


@pytest.fixture
def env():
    private = {name: Ed25519PrivateKey.generate() for name in ("root", "agent-a", "agent-b")}
    public = {name: key.public_key() for name, key in private.items()}
    root = sign_delegation(Delegation(
        delegation_id="d001", parent_digest=None, issuer="root", subject="agent-a",
        audience="invoice-executor", actions=("invoice:read", "invoice:approve"),
        resources=("INV-1001", "INV-1002"), issued_at=NOW - 10,
        expires_at=NOW + 300, remaining_depth=2,
    ), private["root"])
    child = sign_delegation(Delegation(
        delegation_id="d002", parent_digest=delegation_digest(root),
        issuer="agent-a", subject="agent-b", audience="invoice-executor",
        actions=("invoice:read",), resources=("INV-1001",),
        issued_at=NOW, expires_at=NOW + 60, remaining_depth=0,
    ), private["agent-a"])
    return private, public, root, child


def verify(chain, keys, **overrides):
    policy = dict(root_issuer="root", expected_subject="agent-b",
                  expected_audience="invoice-executor", requested_action="invoice:read",
                  requested_resource="INV-1001", now=NOW)
    policy.update(overrides)
    return verify_chain(chain, keys, **policy)


def test_valid_chain(env):
    _, public, root, child = env
    assert verify((root, child), public) is True


@pytest.mark.parametrize("field,value", [
    ("actions", ("invoice:read", "invoice:delete")),
    ("resources", ("INV-1001", "INV-9999")),
    ("expires_at", NOW + 301),
    ("issued_at", NOW - 11),
    ("remaining_depth", 2),
    ("audience", "payment-executor"),
    ("parent_digest", "0" * 64),
])
def test_authority_amplification(env, field, value):
    private, public, root, child = env
    malicious = sign_delegation(replace(child.delegation, **{field: value}), private["agent-a"])
    assert verify((root, malicious), public) is False


def test_wrong_issuer(env):
    private, public, root, child = env
    malicious = sign_delegation(replace(child.delegation, issuer="agent-b"), private["agent-b"])
    assert verify((root, malicious), public) is False


def test_wrong_signing_key(env):
    private, public, root, child = env
    forged = sign_delegation(child.delegation, private["agent-b"])
    assert verify((root, forged), public) is False


def test_leaf_action_denied(env):
    _, public, root, child = env
    assert verify((root, child), public, requested_action="invoice:approve") is False


def test_leaf_resource_denied(env):
    _, public, root, child = env
    assert verify((root, child), public, requested_resource="INV-1002") is False


def test_wrong_final_subject(env):
    _, public, root, child = env
    assert verify((root, child), public, expected_subject="agent-c") is False


def test_expired_leaf(env):
    _, public, root, child = env
    assert verify((root, child), public, now=NOW + 60) is False


def test_missing_root(env):
    _, public, _, child = env
    assert verify((child,), public) is False


def test_reordered_chain(env):
    _, public, root, child = env
    assert verify((child, root), public) is False


def test_chain_splicing(env):
    private, public, root, child = env
    alternative = sign_delegation(replace(root.delegation, delegation_id="alternative-root"), private["root"])
    assert verify((alternative, child), public) is False


def test_delegation_depth_exhausted(env):
    private, public, root, child = env
    grandchild = sign_delegation(replace(
        child.delegation, delegation_id="d003", parent_digest=delegation_digest(child),
        issuer="agent-b", subject="agent-c", remaining_depth=0,
    ), private["agent-b"])
    assert verify((root, child, grandchild), public, expected_subject="agent-c") is False


def test_empty_chain(env):
    _, public, _, _ = env
    assert verify((), public) is False


def test_duplicate_delegation_id(env):
    private, public, root, child = env
    duplicate = sign_delegation(replace(child.delegation, delegation_id="d001"), private["agent-a"])
    assert verify((root, duplicate), public) is False


def test_tampered_signature(env):
    _, public, root, child = env
    altered = replace(child, signature=bytes([child.signature[0] ^ 1]) + child.signature[1:])
    assert verify((root, altered), public) is False


def test_unknown_signer(env):
    _, public, root, child = env
    del public["agent-a"]
    assert verify((root, child), public) is False


def test_future_delegation(env):
    private, public, root, child = env
    future = sign_delegation(replace(child.delegation, issued_at=NOW + 1), private["agent-a"])
    assert verify((root, future), public) is False


def test_child_of_wrong_audience(env):
    private, public, root, child = env
    changed_root = sign_delegation(replace(root.delegation, audience="another-service"), private["root"])
    rebound_child = sign_delegation(replace(child.delegation, parent_digest=delegation_digest(changed_root), audience="another-service"), private["agent-a"])
    assert verify((changed_root, rebound_child), public) is False


def test_malformed_parent_digest(env):
    private, public, root, child = env
    changed_child = sign_delegation(replace(child.delegation, parent_digest="xyz"), private["agent-a"])
    assert verify((root, changed_child), public) is False


def test_boolean_timestamp_rejected(env):
    _, public, root, child = env
    assert verify((root, child), public, now=True) is False


def test_empty_scope_rejected(env):
    private, public, root, child = env
    empty = sign_delegation(replace(child.delegation, actions=()), private["agent-a"])
    assert verify((root, empty), public) is False


def test_modified_root_signature(env):
    _, public, root, child = env
    corrupted = SignedDelegation(root.delegation, b"x" * 64)
    assert verify((corrupted, child), public) is False
