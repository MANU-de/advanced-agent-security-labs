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
    raise NotImplementedError

def sign_grant(grant: Grant, private_key: Ed25519PrivateKey) -> SignedGrant:
    raise NotImplementedError

def verify_grant(signed: SignedGrant, public_key: Ed25519PublicKey, *, expected_issuer: str, expected_principal: str, expected_audience: str, expected_action: str, expected_resource: str, now: int) -> bool:
    raise NotImplementedError
