# Lab 010 — Findings

## Setup
- Python version:
- cryptography / pytest versions:
- Execution date:
- Test result:

## Threat model and trust assumptions
- Root trust anchor provisioned by:
- Signer registry trust boundary:
- Principal authentication assumption:

## Security invariants tested
| Invariant | Attack mutation | Expected result | Observed result |
| --- | --- | --- | --- |
| Action attenuation | Add `invoice:delete` | Denied | |
| Resource attenuation | Add `INV-9999` | Denied | |
| Parent binding | Replace signed root | Denied | |
| Identity binding | Wrong child issuer | Denied | |
| Depth | Delegation after depth zero | Denied | |
| Time validity | Child outlives parent | Denied | |

## Ablation study
Remove one check at a time in a **local copy**, identify the regressing test, and restore the check.

## Limitations
This educational prototype does not implement revocation, key rotation, replay prevention, or actual execution side effects.

## Follow-up research question
What happens when an agent delegates the same bounded authority to multiple workers simultaneously?
