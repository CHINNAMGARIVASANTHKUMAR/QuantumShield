
<div align="center">

![QuantumShield Banner](assets/quantumshield-banner.png)

# 🛡️ QuantumShield

### Post-Quantum Security Readiness & Hybrid Cryptography

**Identify Cryptographic Risks | Analyze | Recommend | Protect**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Backend-000000?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com/)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Research-red?style=for-the-badge)
![Cryptography](https://img.shields.io/badge/Post--Quantum-Cryptography-blueviolet?style=for-the-badge)
![Project](https://img.shields.io/badge/Project-Independent_Research-success?style=for-the-badge)

**Researched and Developed by**

### CHINNAMGARI VASANTHKUMAR

Independent Cybersecurity Researcher & Developer

[Overview](#-project-overview) •
[Features](#-key-features) •
[Architecture](#-system-architecture) •
[Installation](#-installation) •
[Results](#-performance-benchmarks)

</div>

---

## 📌 Project Overview

QuantumShield is an independent cybersecurity research platform developed to identify cryptographic weaknesses, evaluate post-quantum security readiness, provide migration recommendations, and demonstrate hybrid cryptographic protection.

The platform combines website security assessment, source code analysis, post-quantum encryption, digital signatures, security reporting, and cryptographic performance benchmarking within a unified dashboard.

QuantumShield explores practical approaches to preparing existing digital systems for future quantum-computing threats.

---

## 🎯 Research Objectives

- Identify potentially quantum-vulnerable cryptographic algorithms.
- Analyze websites and application source code for visible cryptographic weaknesses.
- Provide actionable cryptographic migration recommendations.
- Demonstrate hybrid post-quantum encryption and decryption.
- Implement optional hybrid digital signatures.
- Generate structured security assessment reports.
- Evaluate cryptographic performance through measurable benchmarks.

---

## ❓ Why QuantumShield?

Future quantum computers may threaten traditional public-key cryptography, including RSA and ECC.

Sensitive encrypted information collected today may potentially be decrypted in the future. This threat is known as:

**Harvest Now, Decrypt Later (HNDL)**

QuantumShield addresses this research problem by helping users understand existing cryptographic risks and explore migration strategies involving post-quantum algorithms.

---

## ⚙️ How QuantumShield Works

<div align="center">

![Animated QuantumShield Workflow](assets/workflow.gif)

</div>

### Assessment Workflow

1. Provide an authorized website or source code.
2. Analyze observable cryptographic weaknesses.
3. Classify findings by severity.
4. Calculate the security readiness score.
5. Generate migration recommendations.
6. Store results and export security reports.

### Encryption Workflow

1. Generate hybrid cryptographic keys.
2. Enter a message or select a file.
3. Encrypt using hybrid key establishment and AES-256-GCM.
4. Optionally apply digital signatures.
5. Generate an encrypted `.qsx` package.
6. Decrypt using the recipient's private key.
7. Verify sender signatures when the trusted sender public key is supplied.

---

## 🚀 Key Features

| Feature | Description |
|---|---|
| 🌐 Website Scanner | Inspects visible website cryptography and TLS configurations |
| 💻 Source Code Scanner | Analyzes Python, JavaScript, TypeScript and Java |
| 🔍 Cryptographic Analysis | Identifies potentially insecure or outdated algorithms |
| 🛠️ Remediation | Provides selected code fixes and migration guidance |
| 🔐 Hybrid Encryption | ML-KEM-768 + X25519 with AES-256-GCM |
| ✍️ Digital Signatures | Ed25519 + ML-DSA-65 |
| 📊 Security Dashboard | Visual readiness scores and severity classification |
| 🗃️ Scan History | Local SQLite database |
| 📑 Report Generation | PDF, HTML, CSV and JSON exports |
| ⚡ Benchmarks | Measures cryptographic operation performance |

---

## 🏗️ System Architecture

<div align="center">

![QuantumShield System Architecture](assets/architecture.png)

</div>

```mermaid
flowchart TD
    A[User] --> B[QuantumShield Dashboard]
    B --> C[Flask REST API]

    C --> D[Website Scanner]
    C --> E[Source Code Scanner]
    C --> F[Hybrid Cryptography Engine]
    C --> G[Benchmark Engine]

    D --> H[Risk Assessment]
    E --> H

    H --> I[Migration Recommendations]
    H --> J[(SQLite History)]

    J --> K[Security Reports]

    F --> L[ML-KEM-768 + X25519]
    L --> M[HKDF-SHA256]
    M --> N[AES-256-GCM Encryption]

    F --> O[Ed25519 + ML-DSA-65 Signatures]
    G --> P[Performance Results]
```

---

## 🔐 Cryptographic Technologies

| Algorithm | Purpose |
|---|---|
| ML-KEM-768 | Post-quantum key encapsulation |
| X25519 | Classical key agreement |
| HKDF-SHA256 | Encryption key derivation |
| AES-256-GCM | Authenticated data encryption |
| ML-DSA-65 | Post-quantum digital signatures |
| Ed25519 | Classical digital signatures |

QuantumShield combines classical and post-quantum cryptographic techniques to demonstrate a hybrid approach to data protection.

---

## 🖥️ Project Screenshots

### 1. Website Security Assessment

![Website Security Dashboard](assets/website-scan.png)

### 2. Cryptographic Findings and Recommendations

![Security Findings](assets/findings-and-recommendations.png)

### 3. Source Code Analysis

![Code Scanner](assets/code-scan.png)

### 4. Performance Benchmark Dashboard

![Benchmark Dashboard](assets/benchmark-dashboard.png)

---

## 🛠️ Technology Stack

<div align="center">

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)

</div>

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask REST API |
| Database | SQLite |
| Cryptography | cryptography, kyber-py, dilithium-py |
| Reporting | ReportLab |
| Testing | Pytest |
| Containerization | Docker |
| Continuous Integration | GitHub Actions |

---

## 📁 Project Structure

```text
QuantumShield/
│
├── .github/
│   └── workflows/
│       └── ci.yml
├── assets/
├── benchmarks/
├── cryptography_engine/
├── documentation/
├── frontend/
├── messenger/
├── scanner/
├── tests/
├── app.py
├── selfcheck.py
├── requirements.txt
├── run_windows.bat
├── Dockerfile
├── docker-compose.yml
├── .gitignore
└── README.md
```

---

## 💻 Installation

### Prerequisites

- Python 3.11 or 3.12
- Git
- VS Code or another Python development environment

### Step 1: Open the Project

Download or clone this repository and open the project folder in VS Code.

### Step 2: Create Virtual Environment

```powershell
python -m venv .venv
```

### Step 3: Install Dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 4: Verify the Environment

```powershell
.\.venv\Scripts\python.exe selfcheck.py
```

### Step 5: Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Step 6: Start QuantumShield

```powershell
.\.venv\Scripts\python.exe app.py
```

### Step 7: Open Dashboard

Open the following URL in your browser:

```text
http://127.0.0.1:5000/
```

### Optional Docker Setup

```bash
docker compose up --build
```

The Docker configuration is included for further deployment testing.

---

## 📊 Performance Benchmarks

<div align="center">

![Cryptographic Performance Visualization](assets/benchmark-latency.png)

</div>

| Cryptographic Operation | Mean Execution Time |
|---|---:|
| ML-KEM-768 Key Generation | 7.486 ms |
| ML-KEM-768 Encapsulation | 10.595 ms |
| ML-KEM-768 Decapsulation | 14.504 ms |
| X25519 Key Agreement | 0.111 ms |
| AES-256-GCM Encryption (1 KiB) | 0.004 ms |
| AES-256-GCM Decryption (1 KiB) | 0.003 ms |
| ML-DSA-65 Signing | 172.146 ms |
| ML-DSA-65 Verification | 25.130 ms |
| Ed25519 Signing | 0.084 ms |

> Results recorded in the project dashboard on 18 December 2026. Performance varies depending on hardware and software configurations.

---

## 🧪 Testing and Validation

The original project development record reports:

- 43 passing Pytest tests.
- 5/5 successful browser checks.
- Hybrid encryption and decryption verification.
- Digital signature verification.
- Website and source code analysis tests.
- Security report generation tests.
- REST API testing.
- Local SQLite history verification.

The included GitHub Actions workflow enables automated testing on Windows and Linux.

---

## 📈 Research Outcomes

QuantumShield demonstrates the integration of cryptographic assessment and hybrid cryptographic operations into an interactive research platform.

The project provides:

- Cryptographic risk visibility.
- Post-quantum migration guidance.
- Hybrid encryption demonstrations.
- Security assessment documentation.
- Reproducible cryptographic benchmarking.
- Practical cybersecurity research experience.

---

## 🛡️ Responsible Usage

QuantumShield is an independent research prototype designed for educational experiments and authorized security assessments.

Only scan systems you own or have permission to assess. Keep private keys and sensitive information confidential.

The platform has not undergone independent security auditing and is not intended to protect production secrets.

---

## 📚 Research References

- [NIST FIPS 203 - ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 - ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 7748 - X25519](https://www.rfc-editor.org/rfc/rfc7748)
- [RFC 8032 - Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [NIST AES-GCM Standard](https://csrc.nist.gov/pubs/sp/800/38/d/final)

---

## 👨‍💻 About the Developer

<div align="center">

### CHINNAMGARI VASANTHKUMAR

**Independent Cybersecurity Researcher & Developer**

Cybersecurity | Post-Quantum Cryptography | Security Analysis | Python Development

</div>

QuantumShield is an independently developed, self-directed research project demonstrating practical skills in cybersecurity, cryptography, backend development, security testing, and technical research documentation.

---

<div align="center">

### 🛡️ QuantumShield

**Understanding Today's Risks. Preparing for Tomorrow's Security.**

⭐ If you find this research project valuable, consider starring the repository.

**Developed by CHINNAMGARI VASANTHKUMAR**

</div>
