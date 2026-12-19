![QuantumShield — Independent cybersecurity research, post-quantum readiness and hybrid cryptography](assets/quantumshield-banner.png)

# QuantumShield

**Assess cryptographic risk. Plan a post-quantum migration. Demonstrate hybrid data protection.**

An independent cybersecurity research platform that inspects websites and source code for cryptographic weaknesses, recommends upgrades, and demonstrates hybrid post-quantum encryption and digital signatures in a local web dashboard.

**Researched and developed by CHINNAMGARI VASANTHKUMAR**

Python · Flask · HTML/CSS/JavaScript · SQLite · Post-Quantum Cryptography

[Overview](#overview) · [Live dashboard evidence](#dashboard-preview) · [Architecture](#system-architecture) · [Quick start](#quick-start) · [Results](#research-results-and-validation) · [About the researcher](#about-the-researcher)

---

## Overview

### The problem

Organizations rely on cryptography to protect data, applications and communications. A future cryptographically relevant quantum computer would threaten widely used public-key algorithms such as RSA and elliptic-curve cryptography. Sensitive encrypted data collected today may also remain valuable long enough to face a future decryption threat — often called **Harvest Now, Decrypt Later (HNDL)**.

Preparing for this transition starts with understanding which algorithms are in use, identifying migration priorities, and evaluating practical alternatives.

### What QuantumShield does

QuantumShield combines two complementary workflows: **cryptographic assessment** and **cryptographic experimentation**.

| Capability | What it means in practice |
| --- | --- |
| Identify | Inspect an authorized website or source code for visible cryptographic weaknesses. |
| Assess | Organize findings by severity and calculate an interpretable readiness score. |
| Recommend | Explain potential upgrades and provide reviewable code changes for selected weak hash patterns. |
| Protect | Generate hybrid keys, encrypt a message or file, and optionally sign the encrypted package. |
| Measure | Record scan history, export reports, and benchmark cryptographic operations. |

**Example:** When the dashboard detects an unencrypted HTTP connection, it identifies the evidence, classifies the finding and presents a TLS migration recommendation. The user can export the assessment and explore post-quantum encryption separately.

QuantumShield is designed to make cryptographic migration concepts understandable to security analysts, developers and researchers, not to replace a comprehensive security audit.

## How it works

![Animated two-path workflow: assess authorized websites or code, review recommendations and export reports; or generate hybrid keys, encrypt and optionally sign a message/file, then decrypt and optionally verify it](assets/workflow.gif)

[View a static version of the workflow](assets/workflow-static.png)

- **Assessment:** Input an authorized target or code sample → review findings and remediation guidance → retain or export the report.
- **Data protection:** Generate recipient keys → encrypt a message or file → share the encrypted package → decrypt with the recipient private key. Optional sender signatures can be verified with a trusted sender public key.

## Dashboard preview

![Original QuantumShield website assessment dashboard showing a readiness score of 75 and one critical finding](assets/website-scan.png)

*Actual project screenshot: website assessment, severity distribution and estimated data sensitivity.*

## Core capabilities

| Module | Implemented functionality |
| --- | --- |
| Website assessment | HTTP/HTTPS inspection, certificate and TLS checks, key-exchange capability probing, accessible HTML/JavaScript cryptography patterns, pasted-source analysis. |
| Code scan & secure | Python, JavaScript, TypeScript and Java source inspection through pasted code, supported files or ZIP uploads; line-level findings and suggestions. |
| Remediation | Selected MD5/SHA-1 hash replacement patterns with SHA-256, change diffs and annotated migration guidance. Python rewrites are checked for syntax validity. |
| Encrypt & decrypt | ML-KEM-768 and X25519 hybrid key establishment, AES-256-GCM authenticated message/file encryption (up to 4 MB), downloadable `.qsx` packages. |
| Digital signatures | Optional combined Ed25519 and ML-DSA-65 signatures; both must verify against the supplied sender public key. |
| History & reports | Local SQLite scan records, score trends, reopening results and PDF, CSV, HTML and JSON exports. |
| Benchmarks | Mean and median timings for nine cryptographic operations, key/signature sizes and local CSV outputs. |

<details>
<summary><strong>See the actual findings and recommendations interface</strong></summary>

![QuantumShield findings showing plain HTTP as a critical issue, supporting evidence and export controls](assets/findings-and-recommendations.png)

</details>

<details>
<summary><strong>See the actual code analysis interface</strong></summary>

![QuantumShield code scan interface showing paste, upload and website inspection options with line-level findings](assets/code-scan.png)

</details>

## System architecture

![Architecture: browser dashboard connects to Flask API, scanner, hybrid cryptography engine and benchmarks; scanner results are stored in SQLite and exported, while benchmarks produce CSV timings](assets/architecture.png)

The web interface sends requests to a Python Flask backend. The scanner identifies patterns and prepares recommendations, the cryptography engine performs hybrid encryption/signing operations, and benchmark utilities measure execution times. Scan history is retained in a local SQLite database.

### Cryptographic design

| Building block | Purpose within QuantumShield |
| --- | --- |
| ML-KEM-768 | Post-quantum key encapsulation (NIST FIPS 203). |
| X25519 | Classical key agreement, combined with ML-KEM in the hybrid construction. |
| HKDF-SHA256 | Derives a per-package encryption key from the combined shared secrets. |
| AES-256-GCM | Authenticated encryption of the message/file and its name. |
| ML-DSA-65 | Optional post-quantum digital signature (NIST FIPS 204). |
| Ed25519 | Optional classical signature used alongside ML-DSA-65. |

The sealed package uses fresh key-establishment material for each encryption. If signing is enabled, both signature algorithms sign the encrypted package. The receiver must supply a trusted sender public key to request signature verification; a signature does not independently establish a person's identity.

> This is an experimental hybrid construction using existing cryptographic libraries, not a newly invented encryption algorithm or a certification of the overall system.

### Technology stack

| Layer | Technology |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Backend and APIs | Python, Flask |
| Cryptography | `cryptography`, `kyber-py`, `dilithium-py` |
| Database | SQLite |
| Reporting | ReportLab and Python exporters |
| Testing | Pytest, browser end-to-end test scripts and a component self-check |
| Packaging and CI | Docker, Docker Compose, GitHub Actions |

## Quick start

### Windows (VS Code)

**Prerequisites:** Python 3.11 or 3.12 and the extracted project directory containing `app.py`.

Open the project folder in VS Code and run these commands in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe selfcheck.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe app.py
```

This uses the virtual environment's interpreter directly, so activation is not required. Alternatively, use the supplied `run_windows.bat` launch script.

Open the local dashboard at **http://127.0.0.1:5000/**.

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python selfcheck.py
python -m pytest -q
python app.py
```

<details>
<summary><strong>Optional Docker configuration</strong></summary>

The repository includes a Dockerfile and Compose configuration:

```bash
docker compose up --build
```

Then open http://127.0.0.1:5000/. The Compose configuration maps the service to localhost and uses a persistent volume for scan history. This deployment option is supplied but not verified in the original test record.

</details>

### A safe demonstration for reviewers

1. Open **Code scan & secure**. Paste the following artificial Python example into a file named `snippet.py`:

   ```python
   import hashlib
   digest = hashlib.md5(b"demo-data").hexdigest()
   ```

2. Select **Analyze and secure** and inspect the finding, proposed SHA-256 replacement and downloadable output.
3. Open **Encrypt & decrypt**, generate a recipient key pair and optional signing keys. Enter a harmless example message and encrypt it.
4. Decrypt the package and, if signing was enabled, verify it with the sender public key. Check that the original message is recovered.
5. Open **History** and review/export the assessment. Use **Benchmarks** to measure the supported algorithms on your own machine.

Use generated demo keys and non-sensitive data. The assessment and encryption workflows are independent; the scanner does not automatically encrypt or modify a remote target.

## Research results and validation

### Demonstrated assessment

The supplied screenshot of the HTTP-target assessment displays the following example results:

| Output | Recorded example |
| --- | --- |
| Readiness score | 75 / 100 |
| Findings | 1 critical |
| Finding identifier | QS-001 |
| Observed evidence | Plain HTTP scheme |
| Proposed direction | TLS 1.3 with hybrid X25519/ML-KEM-768 key exchange where supported |

The score is a heuristic calculated by subtracting severity penalties from 100, floored at zero. It represents observable findings, not the probability that a system is secure.

### Cryptographic performance

![Benchmark chart showing mean latency on a logarithmic axis for nine cryptographic operations, with exact measured values labelled](assets/benchmark-latency.png)

**Sample captured on 18 December 2026.** These are the measurements reported in the supplied dashboard screenshot, not guaranteed performance on another machine. The benchmark source calculates both mean and median timing across 30 trials per operation.

| Operation | Mean (ms) | Median (ms) |
| --- | ---: | ---: |
| ML-KEM-768 key generation | 7.486 | 7.515 |
| ML-KEM-768 encapsulation | 10.595 | 10.349 |
| ML-KEM-768 decapsulation | 14.504 | 13.700 |
| X25519 agreement | 0.111 | 0.081 |
| AES-256-GCM encrypt (1 KiB) | 0.004 | 0.003 |
| AES-256-GCM decrypt (1 KiB) | 0.003 | 0.002 |
| ML-DSA-65 signing | 172.146 | 131.062 |
| ML-DSA-65 verification | 25.130 | 24.616 |
| Ed25519 signing | 0.084 | 0.080 |

<details>
<summary><strong>See the original benchmark dashboard</strong></summary>

![Original QuantumShield benchmark interface with the recorded mean and median values](assets/benchmark-dashboard.png)

</details>

### Test evidence

The supplied project's original test record reports **43 passing Pytest tests** and **5/5 browser checks** on Linux with Python 3.12. The repository also includes a nine-component self-check covering the scanner, encryption/decryption, signatures, reporting and API.

To reproduce the results on your own setup after installing dependencies:

```bash
python selfcheck.py
python -m pytest -q
```

The included GitHub Actions workflow is configured to run tests and the self-check on Windows and Linux with Python 3.11 and 3.12. Refer to the repository's Actions tab for the actual status after publishing; the historical results above are not a live CI badge.

## Repository structure

```text
QuantumShield/
├── .github/workflows/ci.yml  # Automated test workflow
├── assets/                  # README graphics and demo screenshots
├── benchmarks/              # Algorithm timing and size measurement
├── cryptography_engine/     # Hybrid key establishment, sealed packages
├── frontend/index.html      # Local browser dashboard
├── messenger/               # Experimental handshake and ratchet modules
├── scanner/                 # Source, website and TLS analysis; reports
├── tests/                   # Functional, security and API test cases
├── app.py                   # Flask application and endpoints
├── selfcheck.py             # Component verification
├── requirements.txt         # Python dependencies
├── run_windows.bat          # Windows launch helper
├── Dockerfile               # Container build configuration
├── docker-compose.yml       # Local container setup
└── README.md                # Project overview and setup
```

## Responsible research usage

QuantumShield is an independently developed research prototype, intended for local evaluation and authorized cryptographic assessments. It has not undergone independent security auditing. The `kyber-py` implementation is educational and not constant-time; this project is not intended to protect production secrets.

Use only targets you own or have permission to assess. The scanner uses visible content and heuristics rather than exhaustive application testing. Review code changes before applying them, because changing algorithms or hash formats can affect interoperability and data migration. Keep private keys, credentials and local scan records out of public source control. The local dashboard has no multi-user authentication.

## Research references

- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 7748 — Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748)
- [RFC 8032 — Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032)
- [NIST SP 800-38D — Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function](https://www.rfc-editor.org/rfc/rfc5869)

## About the researcher

**CHINNAMGARI VASANTHKUMAR**  
Independent researcher and developer

QuantumShield is a self-directed cybersecurity research project demonstrating practical skills in:

- Cryptographic risk assessment and post-quantum migration research
- Python backend development, REST API design and dashboard integration
- Applied hybrid encryption, digital signatures and secure data-handling experiments
- Security testing, performance analysis and evidence-based technical documentation

For project questions or suggestions, open an issue in this repository.

---

**QuantumShield** — independent research towards understanding and preparing for the post-quantum era.
