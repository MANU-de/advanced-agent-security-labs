"""Optional OpenAI Agents SDK adapter. Not needed for offline core tests.

The chain and trust anchors MUST originate in trusted application context.
"""

import time
from dataclasses import dataclass

from agents import RunContextWrapper, function_tool
from .delegation_chain import SignedDelegation, Ed25519PublicKey, verify_chain


@dataclass
class AppContext:
    chain: tuple[SignedDelegation, ...]
    trusted_keys: dict[str, Ed25519PublicKey]
    authenticated_subject: str


@function_tool
def verify_invoice_read(
    ctx: RunContextWrapper[AppContext], invoice_id: str
) -> str:
    """Verification only; real execution requires a separate controlled gateway."""
    app = ctx.context
    allowed = verify_chain(
        app.chain,
        app.trusted_keys,
        root_issuer="root",
        expected_subject=app.authenticated_subject,
        expected_audience="invoice-executor",
        requested_action="invoice:read",
        requested_resource=invoice_id,
        now=int(time.time()),
    )
    return "verified" if allowed else "denied"
