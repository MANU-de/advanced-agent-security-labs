import time
from dataclasses import dataclass
from agents import RunContextWrapper, function_tool
from .delegation import SignedGrant, Ed25519PublicKey, verify_grant

@dataclass
class AppContext:
    signed_grant: SignedGrant
    trusted_key: Ed25519PublicKey
    principal_id: str

@function_tool
def verify_invoice_authority(ctx: RunContextWrapper[AppContext], invoice_id: str) -> str:
    app = ctx.context
    valid = verify_grant(app.signed_grant, app.trusted_key, expected_issuer='authorization-service', expected_principal=app.principal_id, expected_audience='invoice-executor', expected_action='invoice:approve', expected_resource=invoice_id, now=int(time.time()))
    return 'verified' if valid else 'denied'
