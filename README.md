
![QuantumShield](./quantumshield-banner.png)

# 🛡️ QuantumShield

### Post-Quantum Security Readiness & Hybrid Cryptography

**Assess Cryptographic Risks | Recommend Security Upgrades | Protect Data**

QuantumShield is an independent cybersecurity research platform designed to assess cryptographic vulnerabilities, evaluate post-quantum security readiness, recommend security improvements, and demonstrate hybrid cryptographic protection.

### Researched & Developed by CHINNAMGARI VASANTHKUMAR

**Independent Cybersecurity Researcher & Developer**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-Backend-000000?style=for-the-badge&logo=flask)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Research-red?style=for-the-badge)
![PQC](https://img.shields.io/badge/Post--Quantum-Cryptography-blueviolet?style=for-the-badge)
![Project](https://img.shields.io/badge/Project-Independent_Research-green?style=for-the-badge)

---

## 📌 Project Overview

QuantumShield is a specialized cybersecurity research platform focused on preparing digital systems for future quantum-computing threats.

The platform integrates website security assessment, source code analysis, cryptographic risk identification, hybrid encryption, digital signatures, security reporting, and performance benchmarking into a unified dashboard.

The primary objective is to identify observable cryptographic weaknesses and explore practical migration approaches involving post-quantum cryptography.

---

## 🎯 Research Objectives

- Identify potentially quantum-vulnerable cryptographic algorithms.
- Analyze websites and application source code for cryptographic weaknesses.
- Provide actionable security migration recommendations.
- Demonstrate hybrid post-quantum encryption and decryption.
- Implement optional hybrid digital signatures.
- Generate structured security assessment reports.
- Evaluate cryptographic performance through measurable benchmarks.

---

## ❓ Problem Statement

Modern digital systems depend heavily on traditional cryptographic algorithms such as RSA and ECC.

Future cryptographically relevant quantum computers may threaten these algorithms, creating significant challenges for long-term data confidentiality and security.

One important emerging threat is:

### Harvest Now, Decrypt Later (HNDL)

Attackers may collect encrypted information today and attempt to decrypt it in the future using advanced quantum-computing capabilities.

QuantumShield explores practical approaches to cryptographic risk assessment and post-quantum security migration.

---

## ⚙️ Project Workflow

![Animated QuantumShield Workflow](./workflow.gif)

[View Static Workflow](./workflow-static.png)

### Workflow Process

1. Provide an authorized website or source code.
2. Analyze observable cryptographic weaknesses.
3. Identify and classify security findings.
4. Calculate a security readiness score.
5. Generate migration recommendations.
6. Export security assessment reports.
7. Explore hybrid encryption and digital signatures independently.
8. Evaluate cryptographic performance.

---

## 🚀 Key Features

| Feature | Description |
|---|---|
| 🌐 Website Security Scanner | Analyzes visible cryptographic weaknesses and TLS configurations |
| 💻 Source Code Analysis | Inspects Python, JavaScript, TypeScript and Java code |
| 🔍 Risk Assessment | Identifies potentially insecure cryptographic algorithms |
| 🛠️ Remediation | Provides selected code fixes and migration recommendations |
| 🔐 Hybrid Encryption | Combines ML-KEM-768, X25519 and AES-256-GCM |
| ✍️ Digital Signatures | Supports optional Ed25519 and ML-DSA-65 signatures |
| 📊 Security Dashboard | Displays readiness scores and findings |
| 🗃️ Scan History | Stores scan results in SQLite |
| 📑 Security Reports | Supports PDF, HTML, CSV and JSON |
| ⚡ Benchmarking | Measures cryptographic operation performance |

---

## 🏗️ System Architecture

![QuantumShield Architecture](./architecture.png)

```mermaid
flowchart TD
    A[User] --> B[QuantumShield Dashboard]
    B --> C[Flask Backend API]

    C --> D[Website Scanner]
    C --> E[Source Code Scanner]
    C --> F[Hybrid Cryptography Engine]
    C --> G[Performance Benchmark Engine]

    D --> H[Cryptographic Risk Assessment]
    E --> H

    H --> I[Security Recommendations]
    H --> J[(SQLite Database)]

    J --> K[Security Reports]

    F --> L[ML-KEM-768 + X25519]
    L --> M[HKDF-SHA256]
    M --> N[AES-256-GCM Encryption]

    F --> O[Ed25519 + ML-DSA-65]
    G --> P[Performance Results]
```

The frontend communicates with a Flask REST API. Each backend module performs a specific research function, including cryptographic assessment, encryption, signature operations, report generation and benchmarking.

---

## 🔐 Cryptographic Technologies

| Algorithm | Purpose |
|---|---|
| ML-KEM-768 | Post-quantum key encapsulation |
| X25519 | Classical key agreement |
| HKDF-SHA256 | Cryptographic key derivation |
| AES-256-GCM | Authenticated data encryption |
| ML-DSA-65 | Post-quantum digital signatures |
| Ed25519 | Classical digital signatures |

The hybrid cryptographic engine combines classical and post-quantum algorithms to demonstrate an alternative approach to data protection.

---

## 🖥️ Project Screenshots

### 1. Website Security Assessment

![Website Security Dashboard](./website-scan.png)

### 2. Cryptographic Findings and Recommendations

![Security Findings](./findings-and-recommendations.png)

### 3. Source Code Security Analysis

![Code Scanner](./code-scan.png)

### 4. Cryptographic Performance Dashboard

![Benchmark Dashboard](./benchmark-dashboard.png)

---

## 🛠️ Technology Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)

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

## 💻 Installation and Execution

### Prerequisites

- Python 3.11 or 3.12
- Git
- Visual Studio Code
- Complete QuantumShield source code

### Step 1: Create Virtual Environment

```powershell
python -m venv .venv
```

### Step 2: Install Dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 3: Verify Project Components

```powershell
.\.venv\Scripts\python.exe selfcheck.py
```

### Step 4: Execute Test Cases

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Step 5: Run QuantumShield

```powershell
.\.venv\Scripts\python.exe app.py
```

### Step 6: Access the Dashboard

Open your browser and navigate to:

http://127.0.0.1:5000/

### Optional Docker Configuration

```bash
docker compose up --build
```

The Docker configuration is supplied for further deployment testing.

---

## 📊 Performance Benchmarks

![Cryptographic Performance Chart](./benchmark-latency.png)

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

> Benchmark measurements were recorded on 18 December 2026. Actual performance depends on hardware and software configurations.

---

## 🧪 Testing and Validation

The original project development test record reports:

- 43 passing Pytest test cases.
- 5/5 successful browser checks.
- Hybrid encryption and decryption verification.
- Digital signature verification.
- Website and source code scanner testing.
- Security report generation testing.
- REST API verification.
- Local database testing.

The project also includes a GitHub Actions workflow for automated testing on Windows and Linux.

---

## 📁 Project Structure

After uploading the complete project source, the repository structure is:

```text
QuantumShield/
│
├── .github/
│   └── workflows/
│       └── ci.yml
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
├── architecture.png
├── benchmark-dashboard.png
├── benchmark-latency.png
├── code-scan.png
├── findings-and-recommendations.png
├── quantumshield-banner.png
├── website-scan.png
├── workflow-static.png
├── workflow.gif
└── README.md
```

---

## 📈 Research Outcomes

QuantumShield demonstrates a practical integration of cryptographic assessment, hybrid encryption, digital signatures and performance analysis.

The project provides:

- Improved cryptographic risk visibility.
- Post-quantum migration recommendations.
- Hybrid encryption demonstrations.
- Evidence-based security assessment reports.
- Reproducible cryptographic performance benchmarks.
- An interactive platform for cybersecurity research.

---

## 🚀 Future Research Scope

- Expanded cryptographic algorithm detection.
- Enterprise cryptographic inventory management.
- Integration with security monitoring platforms.
- Advanced post-quantum migration assessment.
- Independent cryptographic security auditing.
- Improved enterprise deployment and access control.

---

## 🛡️ Responsible Research Usage

QuantumShield is an independent cybersecurity research prototype intended for authorized security assessments and cryptographic experimentation.

Only assess websites, applications and systems for which you have permission.

The project has not undergone independent security auditing and should not be used to protect production secrets.

---

## 📚 Research References

- [NIST FIPS 203 - ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 - ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 7748 - X25519](https://www.rfc-editor.org/rfc/rfc7748)
- [RFC 8032 - Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [NIST AES-GCM Standard](https://csrc.nist.gov/pubs/sp/800/38/d/final)

---

## 👨‍💻 About the Developer

### CHINNAMGARI VASANTHKUMAR

**Independent Cybersecurity Researcher & Developer**

### Technical Skills

- Cybersecurity and Vulnerability Assessment
- Post-Quantum Cryptography
- Network Security
- Python Development
- REST API Development
- Cryptographic Risk Analysis
- Security Testing and Performance Benchmarking
- Technical Research and Documentation

QuantumShield is a self-directed research project developed independently to explore emerging cybersecurity challenges and post-quantum cryptographic technologies.

[![GitHub](https://img.shields.io/badge/GitHub-Connect-181717?style=for-the-badge&logo=github)](https://github.com/CHINNAMGARIVASANTHKUMAR)

---

<div align="center">

## 🛡️ QuantumShield

### Understanding Today's Risks. Preparing for Tomorrow's Security.

⭐ If you find this research project valuable, consider starring the repository.

**Researched & Developed by CHINNAMGARI VASANTHKUMAR**

</div>
