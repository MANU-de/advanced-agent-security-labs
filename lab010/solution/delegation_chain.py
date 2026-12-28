"""Lab 010: signed delegation chain verification (educational implementation).

The key registry, the authenticating principal and the policy arguments must all
come from trusted application configuration, never the LLM or the received chain.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DOMAIN = b"neuralstack:delegation-chain:v1\x00"
MAX_CHAIN_LENGTH = 8


@dataclass(frozen=True)
class Delegation:
    delegation_id: str
    parent_digest: str | None
    issuer: str
    subject: str
    audience: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    issued_at: int
    expires_at: int
    remaining_depth: int


@dataclass(frozen=True)
class SignedDelegation:
    delegation: Delegation
    signature: bytes


def canonical_payload(delegation: Delegation) -> bytes:
    """Deterministic JSON for this fixed Python-only schema (not RFC 8785)."""
    return json.dumps(
        asdict(delegation),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sign_delegation(delegation: Delegation, key: Ed25519PrivateKey) -> SignedDelegation:
    return SignedDelegation(
        delegation=delegation,
        signature=key.sign(DOMAIN + canonical_payload(delegation)),
    )


def delegation_digest(signed: SignedDelegation) -> str:
    """Bind the complete signed parent (payload + signature) to its child."""
    return hashlib.sha256(
        DOMAIN + canonical_payload(signed.delegation) + signed.signature
    ).hexdigest()


def valid_schema(delegation: Delegation) -> bool:
    if type(delegation) is not Delegation:
        return False

    identifiers = (
        delegation.delegation_id,
        delegation.issuer,
        delegation.subject,
        delegation.audience,
    )
    if not all(type(value) is str and bool(value) for value in identifiers):
        return False

    for scope in (delegation.actions, delegation.resources):
        if type(scope) is not tuple or not scope:
            return False
        if not all(type(value) is str and bool(value) for value in scope):
            return False
        if len(set(scope)) != len(scope):
            return False

    if not all(
        type(value) is int
        for value in (
            delegation.issued_at,
            delegation.expires_at,
            delegation.remaining_depth,
        )
    ):
        return False

    if delegation.parent_digest is not None:
        if type(delegation.parent_digest) is not str:
            return False
        if re.fullmatch(r"[0-9a-f]{64}", delegation.parent_digest) is None:
            return False

    return (
        delegation.issued_at < delegation.expires_at
        and 0 <= delegation.remaining_depth < MAX_CHAIN_LENGTH
    )


def verify_signature(signed: SignedDelegation, key: Ed25519PublicKey) -> bool:
    if type(signed) is not SignedDelegation:
        return False
    if type(signed.signature) is not bytes or len(signed.signature) != 64:
        return False
    if not isinstance(key, Ed25519PublicKey):
        return False
    if not valid_schema(signed.delegation):
        return False
    try:
        key.verify(signed.signature, DOMAIN + canonical_payload(signed.delegation))
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


def is_attenuated(parent: SignedDelegation, child: SignedDelegation) -> bool:
    """Verify relationship/scope only; caller MUST verify signatures first."""
    p = parent.delegation
    c = child.delegation
    return (
        c.parent_digest == delegation_digest(parent)
        and c.issuer == p.subject
        and c.audience == p.audience
        and set(c.actions).issubset(p.actions)
        and set(c.resources).issubset(p.resources)
        and c.issued_at >= p.issued_at
        and c.expires_at <= p.expires_at
        and p.remaining_depth > 0
        and 0 <= c.remaining_depth < p.remaining_depth
    )


def verify_chain(
    chain: tuple[SignedDelegation, ...],
    trusted_keys: dict[str, Ed25519PublicKey],
    *,
    root_issuer: str,
    expected_subject: str,
    expected_audience: str,
    requested_action: str,
    requested_resource: str,
    now: int,
) -> bool:
    """Validate complete anchored chain and the final leaf's requested access.

    This grants permission only for an externally authenticated subject; does not
    perform the action or protect against replay, revocation or key compromise.
    """
    if type(chain) is not tuple or not 1 <= len(chain) <= MAX_CHAIN_LENGTH:
        return False
    if type(now) is not int:
        return False

    seen_ids: set[str] = set()
    for index, signed in enumerate(chain):
        if type(signed) is not SignedDelegation:
            return False
        d = signed.delegation
        if not valid_schema(d):
            return False
        if d.delegation_id in seen_ids:
            return False
        seen_ids.add(d.delegation_id)
        if not d.issued_at <= now < d.expires_at:
            return False
        if d.audience != expected_audience:
            return False
        key = trusted_keys.get(d.issuer)
        if not verify_signature(signed, key):
            return False
        if index == 0:
            if d.issuer != root_issuer or d.parent_digest is not None:
                return False
        elif not is_attenuated(chain[index - 1], signed):
            return False

    leaf = chain[-1].delegation
    return (
        leaf.subject == expected_subject
        and requested_action in leaf.actions
        and requested_resource in leaf.resources
    )
