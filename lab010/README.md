# Lab 010 — Delegation Chains & Authority Attenuation

**NeuralStack | MS — Advanced Agent Security Labs · Phase II**

**Difficulty:** Advanced · **Estimated time:** 50–60 minutes · **Language:** Python 3.11+

## Research question

Can an agent holding an authentic Ed25519 signing key create an apparently valid sub-delegation that *exceeds* its parent's authority? This lab shows that validating signatures alone is not enough: every link in a chain must satisfy strict scope attenuation and a cryptographically bound parent relationship.

> A valid signature does not imply a valid delegation.

## Threat model

A trusted root signs an authorization for Agent A. Agent A is potentially compromised and can sign arbitrary child grants using its *legitimate* private key. The execution service maintains an independently configured root trust anchor and signer registry. The requested operation and authenticated final principal come from the trusted execution context; not from the untrusted model.

An attacker may attempt to widen actions/resources, extend time bounds, change audience, exhaust delegation depth, splice unrelated parent chains, or forge signatures.

## Directory layout

```text
lab010/
├── README.md
├── requirements.txt
├── requirements-agent.txt
├── .gitignore
├── starter/
│   ├── __init__.py
│   ├── delegation_chain.py
│   └── test_delegation_chain.py
└── solution/
    ├── __init__.py
    ├── delegation_chain.py
    └── test_delegation_chain.py
```

The starter implements schema validation, deterministic serialization, Ed25519 signing, and signature verification. **Your tasks are `is_attenuated()` and `verify_chain()`.** The solution contains reference implementations for self-assessment.

## Getting started

From `lab010/`:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest starter -q
```

Starter tests **intentionally fail** while the TODO functions raise `NotImplementedError`. Implement both functions, then rerun the tests. Do not copy the solution until you have tried the challenge.

Check the reference implementation independently:

```bash
python -m pytest solution -q
```

Optional OpenAI Agents SDK dependencies:

```bash
python -m pip install -r requirements-agent.txt
```

The core lab needs no API key or network request once dependencies have been installed.

## Acceptance criteria

1. Verify every link's signature using locally configured trusted keys.
2. Require the exact root issuer and reject omitted or reordered roots.
3. Bind each child to the complete, signed parent via `parent_digest`.
4. Require the child issuer to equal the parent subject and preserve audience.
5. Require child actions/resources to be nonempty subsets of parent scopes.
6. Require child validity to be contained in parent validity and valid at `now`.
7. Require remaining delegation depth to decrease strictly.
8. Check final subject against the independently authenticated principal.
9. Check requested action/resource against the *leaf* authorization.
10. Reject duplicate delegation IDs and malformed structures.

## Runbook and adversarial evaluation

After achieving a green reference suite, deliberately remove **one** control at a time: `actions` subset, `resources` subset, digest binding, issuer–subject binding, or depth reduction. Rerun `pytest` and record which regression test catches the bug. Restore the control before your next experiment.

Suggested `FINDINGS.md` sections: tested invariant, attack mutation, expected behavior, observed tests, limitations, and follow-up research questions.

## Architectural principles and limits

- **Complete mediation:** every delegation link is verified, not only the leaf.
- **Trusted identity binding:** the subject, requested action and resource are supplied to policy evaluation by trusted application code.
- **Authority monotonicity:** delegated authority can only remain equal or decrease. This lab permits equal action/resource subsets but requires a strictly decreasing delegation depth.
- **Fail closed:** missing, malformed, tampered, untrusted or expired chains are denied.

The deterministic JSON encoding is intentionally *Python-schema-specific*; it is **not** a cross-language RFC 8785 canonicalization implementation. This lab is an **educational prototype, not a production authorization protocol**. The globally configured signer-key map is an explicit trusted registry; the execution service must securely provision and maintain it. Key rotation, revocation, key proof-of-possession, persistent replay protection, cross-worker lease fencing, audit integrity, and actual executor side effects are outside scope. Integrate with earlier single-use grant and secure execution labs before treating verification as execution authorization.

## Further reading

- [RFC 8032 — EdDSA](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 8693 — OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [RFC 3820 — Proxy Certificate Profile](https://www.rfc-editor.org/rfc/rfc3820)
- [Biscuit Authorization](https://www.biscuitsec.org/)

## License

Apache License, Version 2.0 — refer to the repository-root [LICENSE](../LICENSE).

Copyright © 2026 Manuela Schrittwieser — NeuralStack | MS.
