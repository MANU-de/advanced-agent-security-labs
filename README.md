# NeuralStack | MS — Advanced Agent Security Labs

**Phase II · Advanced Agent Security Engineering**

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Testing](https://img.shields.io/badge/Testing-pytest-blue)
![Status](https://img.shields.io/badge/Status-Active%20Development-green)
![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue) 
## Project Overview

Advanced Agent Security Labs is a hands-on learning and research project by **Manuela Schrittwieser — NeuralStack | MS**, focused on the design, implementation, and adversarial evaluation of secure AI agent systems.

The project explores how autonomous agents can operate across trust boundaries without gaining authority beyond their explicitly assigned permissions. It combines AI engineering, applied cryptography, distributed systems, and security engineering through incremental, reproducible Python experiments.

Phase II builds on the foundational AI Agent Engineering Labs (001–008), moving from local authorization and execution controls toward cryptographically verifiable delegation, machine-to-machine trust, and distributed execution integrity.

> An AI agent may propose an action. Its authority to execute that action must be established and enforced independently of the model.

## Research Objectives

- Establish cryptographically verifiable authorization across independent services.
- Investigate delegation chains and prevent downstream authority amplification.
- Preserve execution integrity under concurrency, replay, and partial failure.
- Explore tamper-evident audit trails and trustworthy execution evidence.
- Evaluate security invariants under generated and combined adversarial scenarios.
- Translate research concepts into reproducible engineering practices.

## Lab Roadmap

| Lab | Topic | Core concepts | Status |
| --- | --- | --- | --- |
| [009](./lab009/) | Cryptographically Signed Delegation | Ed25519, trust anchors, audience binding, deterministic serialization | Available |
| [010](./lab010/) | Delegation Chains & Authority Attenuation | Scope reduction, chain verification, delegation depth | Available |
| 011 | Distributed Execution & Fencing Tokens | Worker ownership, stale execution, fencing | Planned |
| 012 | Tamper-Evident Security Audit Trails | Hash chains, execution receipts, verification | Planned |
| 013 | Property-Based Security Testing | Hypothesis, generated inputs, security invariants | Planned |
| 014 | Multi-Agent Adversarial Security Lab | Compromised agents, delegation abuse, combined attacks | Planned |

The roadmap is incremental. Each lab introduces a new security problem while building on earlier concepts. Planned topics may evolve as the research progresses.

## Security Architecture

```mermaid
flowchart TD
    A[Untrusted input] --> B[AI agent / action proposal]
    B --> C[Trusted authorization gateway]
    C --> D[Cryptographic verification]
    D --> E[Local policy enforcement]
    E --> F[Persistent execution authority]
    F --> G[Controlled executor]
    G --> H[Execution evidence and recovery]
```

This diagram represents the target architecture across the curriculum, not functionality already implemented in every lab.

The central design principles are least privilege, complete mediation, separation of duties, fail-closed authorization, and explicit trust boundaries. Model output is treated as an untrusted proposal rather than a source of authority. Cryptographic authenticity is necessary in the signed-delegation scenarios, but does not replace authorization policy, replay protection, or independent identity verification.

## Repository Structure

```text
advanced-agent-security-labs/
├── README.md
└── lab009/
    ├── README.md
    ├── .gitignore
    ├── requirements.txt
    ├── requirements-agent.txt
    ├── starter/
    └── solution/
```

Additional lab directories will be added as the curriculum develops.

## Learning Methodology

Each lab is designed for approximately 30–60 minutes and includes a threat model, an implementation task, acceptance criteria, executable security tests, common pitfalls, and a reference solution. Start with the incomplete implementation, run the tests, implement the missing controls, and compare your results with the reference solution only after attempting the exercise independently.

The intended audience includes AI and LLM engineers, security engineers, software developers, and researchers with intermediate to advanced Python knowledge.

## Getting Started

Requirements: Python 3.11 or newer, Git, and a code editor such as Cursor or VS Code.

From the repository root:

```bash
cd lab009
python -m venv .venv
```

Activate the virtual environment on Linux or macOS:

```bash
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install the core dependencies and run the starter tests:

```bash
python -m pip install -r requirements.txt
python -m pytest starter -v
```

The starter tests are expected to fail until the missing functionality is implemented. To evaluate the reference implementation:

```bash
python -m pytest solution -v
```

The core Lab 009 tests run locally without an LLM API key. The optional OpenAI Agents SDK integration requires additional dependencies:

```bash
python -m pip install -r requirements-agent.txt
```

Consult each lab's README for its specific requirements and limitations.

## Technology Stack

| Technology | Purpose |
| --- | --- |
| Python | Security controls and experimental implementations |
| pytest | Deterministic security regression tests |
| cryptography | Ed25519 signatures and verification |
| OpenAI Agents SDK | Optional agent integration |
| SQLite | Persistent authorization and execution state in relevant labs |
| Hypothesis | Planned property-based security evaluation |
| Docker | Optional isolation for future experiments |

## Security Evaluation and Limitations

The labs distinguish model-level robustness from architecture-level enforcement. A compromised model should not be able to bypass independently enforced authorization boundaries within the stated threat model.

Tests evaluate specific security properties under controlled assumptions. Passing tests is not proof of comprehensive security. The implementations are educational prototypes, not production-ready authorization protocols or compliance certifications. Use synthetic data and isolated environments. Do not expose real credentials or private keys in experiments.

## Contributions

Technical feedback, reproducible test cases, architectural discussions, and responsible reports of weaknesses in the experimental implementations are welcome. When proposing changes, describe the threat model, expected security property, reproduction steps, and relevant test coverage. Do not submit secrets or sensitive production data.

## About NeuralStack | MS

NeuralStack | MS is an AI Security Engineering initiative by **Manuela Schrittwieser**, combining technical writing, applied research, software engineering, and education to support the development of secure and trustworthy AI systems.

This repository is part of an evolving knowledge ecosystem that connects theoretical security principles with practical, reproducible experiments.

## License

This project is licensed under the Apache License, Version 2.0.

Copyright © 2026 Manuela Schrittwieser — NeuralStack | MS.

You are free to use, modify, and distribute this project
in accordance with the terms of the license.

See the LICENSE file for details.

---

**NeuralStack | MS — AI Security Engineering**  
Created and maintained by Manuela Schrittwieser.
