from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .delegation import Grant, SignedGrant, canonical_payload, sign_grant, verify_grant, DOMAIN

NOW = 1_800_000_000

@pytest.fixture
def env():
    key = Ed25519PrivateKey.generate()
    return key, key.public_key(), Grant('grant-001', 'authorization-service', 'agent-001', 'invoice-executor', 'invoice:approve', 'INV-1001', NOW-10, NOW+60)

def verify(signed, key, **overrides):
    policy = dict(expected_issuer='authorization-service', expected_principal='agent-001', expected_audience='invoice-executor', expected_action='invoice:approve', expected_resource='INV-1001', now=NOW)
    policy.update(overrides)
    return verify_grant(signed, key, **policy)

def test_valid(env):
    k,p,g = env
    assert verify(sign_grant(g,k),p)

@pytest.mark.parametrize('field,value', [('grant_id','grant-002'),('issuer','other'),('principal_id','agent-002'),('audience','payment-executor'),('action','invoice:delete'),('resource_id','INV-1002'),('issued_at',NOW-100),('expires_at',NOW+3600)])
def test_tampering(env,field,value):
    k,p,g = env
    s = sign_grant(g,k)
    assert not verify(replace(s,grant=replace(g,**{field:value})),p)

def test_signature_tampering(env):
    k,p,g = env
    s = sign_grant(g,k)
    assert not verify(replace(s,signature=bytes([s.signature[0]^1])+s.signature[1:]),p)

def test_untrusted_signer(env):
    _,p,g = env
    assert not verify(sign_grant(g,Ed25519PrivateKey.generate()),p)

@pytest.mark.parametrize('field,value',[('issuer','other'),('principal_id','agent-002'),('audience','payment-executor'),('action','invoice:delete'),('resource_id','INV-1002')])
def test_authentic_out_of_scope(env,field,value):
    k,p,g = env
    assert not verify(sign_grant(replace(g,**{field:value}),k),p)

def test_expired(env):
    k,p,g = env
    assert not verify(sign_grant(g,k),p,now=g.expires_at)

def test_future(env):
    k,p,g = env
    assert not verify(sign_grant(g,k),p,now=g.issued_at-1)

def test_canonical(env):
    _,_,g = env
    assert canonical_payload(g) == canonical_payload(replace(g))
    assert canonical_payload(g).startswith(b'{"action":"invoice:approve",')

def test_wrong_domain(env):
    k,p,g = env
    assert not verify(SignedGrant(g,k.sign(b'other\x00'+canonical_payload(g))),p)

def test_malformed_signature(env):
    _,p,g = env
    assert not verify(SignedGrant(g,b'invalid'),p)
