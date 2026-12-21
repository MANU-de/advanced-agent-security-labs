# NeuralStack | MS — Lab 009: Cryptographically Signed Delegation

Phase II · Advanced Agent Security Engineering · 50–60 minutes

## Objective
Implement Ed25519-signed authorization grants and enforce local policy independently of signature validity. Assume the agent and transport are untrusted; issuer keys and verifier policy are trusted. All examples are simulated.

## Setup
Python 3.11+ recommended. From this directory:

```sh
python -m venv .venv
python -m pip install -r requirements.txt
python -m pytest starter -q
```
Activate the virtual environment before installing (`.venv\Scripts\Activate.ps1` on PowerShell or `source .venv/bin/activate` on POSIX). Starter failures are intentional. Implement the three functions in `starter/delegation.py`. Do not change the tests to make incorrect implementations pass.

## Acceptance criteria
- Deterministic UTF-8 JSON with sorted keys, compact separators and protocol domain separation.
- Sign every grant field; verify against a locally trusted Ed25519 public key.
- Enforce issuer, authenticated principal, audience, action, resource and `issued_at <= now < expires_at`.
- Reject modified fields, corrupt signatures, unknown signers and authentic but out-of-scope grants.

## Self-check
`python -m pytest solution -q` runs the reference tests. Inspect `solution/delegation.py` only after attempting the exercise. Optional SDK adapter: install `requirements-agent.txt`; it verifies authority only, and does not execute approvals.

## Pitfalls and limitations
Signatures do not prevent replay. Combine with a persistent atomic single-use store from Lab 007, binding the registered grant to the signed payload digest. Never accept a public key supplied by the untrusted agent. Principal authentication is external. This reduced JSON encoding is not RFC 8785. No wire parser, revocation, key rotation, proof of possession, delegation chains or real execution is implemented. SDK adapter is not live-tested. Test keys are generated in memory; no private keys or credentials are distributed.

## References
- https://www.rfc-editor.org/rfc/rfc8032
- https://www.rfc-editor.org/rfc/rfc8785
- https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/

Next: Lab 010 — Delegation Chains & Authority Attenuation.
