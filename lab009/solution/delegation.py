from dataclasses import dataclass, asdict
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

DOMAIN = b'neuralstack:delegation:v1\x00'

@dataclass(frozen=True)
class Grant:
    grant_id: str
    issuer: str
    principal_id: str
    audience: str
    action: str
    resource_id: str
    issued_at: int
    expires_at: int

@dataclass(frozen=True)
class SignedGrant:
    grant: Grant
    signature: bytes

def canonical_payload(grant: Grant) -> bytes:
    return json.dumps(asdict(grant), sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('utf-8')

def sign_grant(grant: Grant, private_key: Ed25519PrivateKey) -> SignedGrant:
    return SignedGrant(grant, private_key.sign(DOMAIN + canonical_payload(grant)))

def verify_grant(signed: SignedGrant, public_key: Ed25519PublicKey, *, expected_issuer: str, expected_principal: str, expected_audience: str, expected_action: str, expected_resource: str, now: int) -> bool:
    if type(signed) is not SignedGrant or type(signed.grant) is not Grant:
        return False
    g = signed.grant
    if not all(type(v) is str and v for v in (g.grant_id, g.issuer, g.principal_id, g.audience, g.action, g.resource_id)):
        return False
    if not all(type(v) is int for v in (now, g.issued_at, g.expires_at)):
        return False
    if type(signed.signature) is not bytes or len(signed.signature) != 64 or not isinstance(public_key, Ed25519PublicKey):
        return False
    try:
        public_key.verify(signed.signature, DOMAIN + canonical_payload(g))
    except (InvalidSignature, TypeError, ValueError):
        return False
    return (g.issuer, g.principal_id, g.audience, g.action, g.resource_id) == (expected_issuer, expected_principal, expected_audience, expected_action, expected_resource) and g.issued_at <= now < g.expires_at
