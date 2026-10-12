<p align="center">
  <img src="https://raw.githubusercontent.com/Aneesh-Poniyan/Vigitra/main/docs/screenshots/dashboard.png" onerror="this.src='docs/screenshots/dashboard.png'" alt="Vigitra Banner" width="100%">
</p>

<h1 align="center">Vigitra — Autonomous DNS Threat Intelligence & SIEM</h1>

<p align="center">
  <strong>An Intelligent DNS-Layer Detection, Sinkholing & Security Information Event Management (SIEM) Platform</strong>
</p>

<p align="center">
  <a href="#overview"><img src="https://img.shields.io/badge/Platform-Vigitra%20SIEM-00d4ff?style=for-the-badge&logo=shield" alt="Platform"></a>
  <a href="#stack"><img src="https://img.shields.io/badge/Python-3.10%20%7C%203.14-blue?style=for-the-badge&logo=python" alt="Python"></a>
  <a href="#detection-engines"><img src="https://img.shields.io/badge/ML%20Engine-Random%20Forest%20%2B%20IsoForest-success?style=for-the-badge" alt="ML"></a>
  <a href="#api"><img src="https://img.shields.io/badge/API-REST%20%2B%20CORS%20Ready-orange?style=for-the-badge" alt="API"></a>
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT-red?style=for-the-badge" alt="License"></a>
</p>

---

## 📌 Overview

**Vigitra** is an enterprise-grade DNS-layer cybersecurity platform engineered to detect, classify, and mitigate advanced domain threats in real time. Operating as an intelligent hybrid between an **in-line DNS proxy filter** and a **high-fidelity SIEM dashboard**, Vigitra autonomously identifies cyber attacks before HTTP payloads or socket connections can ever be initiated.

Vigitra combines **dual machine learning models (Random Forest + Isolation Forest)**, heuristic entropy algorithms, dynamic live threat feed ingestion, and multi-agent generative AI explainability to provide deep defense-in-depth against evasive command-and-control (C2) operations.

---

## 📸 Interface Preview

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Vigitra Overview Dashboard" width="100%">
  <em>Figure 1: Main SIEM Network Overview — Real-time telemetry, threat velocity stream, and slide-in toast detections.</em>
</p>

<details>
  <summary><b>🔍 View Additional Platform Screens (Query Logs, Threat Intel & Settings)</b></summary>
  <br>

  <p align="center">
    <img src="docs/screenshots/queries_log.png" alt="Vigitra Query Log" width="90%">
    <br><em>Figure 2: Master Query Log with live inspection, risk categorization, and pagination.</em>
  </p>

  <p align="center">
    <img src="docs/screenshots/threat_intel.png" alt="Vigitra Threat Intel DB" width="90%">
    <br><em>Figure 3: Global OSINT Threat Intelligence repository with 160,000+ indexed malicious indicators.</em>
  </p>

  <p align="center">
    <img src="docs/screenshots/settings.png" alt="Vigitra Policy Settings" width="90%">
    <br><em>Figure 4: Policy Engine Configuration, model threshold toggles, and whitelist controls.</em>
  </p>
</details>

---

## ⚡ Key Capabilities

### 🛡️ 1. Multi-Vector Threat Detection
- **Domain Generation Algorithms (DGA):** Random Forest classifier trained on 15,000+ legitimate and algorithmic domain families (96.6% accuracy).
- **DNS Tunneling & Exfiltration:** Isolation Forest anomaly detector flagging base64-encoded subdomains, data staging, and covert protocol channels.
- **Brand Impersonation & Phishing:** Levenshtein distance, Jaro-Winkler similarity, and keyword heuristics detecting typosquatting targeting major brands.
- **Fast Flux Botnet Identification:** Tracks rapid-change DNS A-record resolutions across short TTLs to pinpoint distributed proxy networks.
- **DNS Shadowing Protection:** Monitors parent domain volume to prevent attackers from secretly registering malicious subdomains on compromised legit domains.

### 🌐 2. Autonomous Proxy & Sinkholing
- Operates a high-speed UDP DNS Proxy on port `5054` (or port `53`).
- **Instant Sinkhole:** Malicious domains are sinkholed to `0.0.0.0` within `< 1ms`.
- **System Forwarding:** Safe queries are seamlessly forwarded to upstream DNS servers with dynamic network auto-discovery.
- **Zero-Latency Safe Whitelist:** In-memory $O(1)$ lookup guarantees instant clearance for verified services (`google.com`, `github.com`, `microsoft.com`).

### 🤖 3. Multi-AI Explainability & Copilot
- Integrates contextual synthesis via **Gemini 1.5**, **Claude 3.5**, and **GPT-3.5**.
- Transforms raw probabilistic model weights into actionable, human-readable SOC incident summaries with clear remediation advice.

### 📊 4. Dark Cyber SIEM Dashboard
- Liquid Glass dark theme with electric cyan glows and Syne / JetBrains Mono typography.
- Real-time Chart.js threat velocity streaming.
- Live attack toast alert dispatch system.

---

## 🏗️ System Architecture

```mermaid
graph TD
    Client[End Host / Client Browser] -->|UDP DNS Query :5054| Proxy[Vigitra DNS Proxy Engine]
    
    Proxy --> Cache{LUT / In-Memory Cache}
    Cache -->|Whitelisted / Safe| Upstream[Upstream DNS Resolver]
    Upstream --> Client
    
    Cache -->|Unknown / Uncached| ThreatEngine[Vigitra Threat Engine]
    
    subgraph Analytics Core
        ThreatEngine --> Lexical[Lexical & Entropy Analysis]
        ThreatEngine --> RFModel[DGA Random Forest Model]
        ThreatEngine --> IsoModel[Tunneling Isolation Forest]
        ThreatEngine --> OSINT[OSINT Blocklist: 160k+ Entries]
        ThreatEngine --> Shadowing[Fast Flux & Shadowing Tracker]
    end
    
    ThreatEngine --> Verdict{Weighted Threat Score >= 60}
    Verdict -->|Malicious| Sinkhole[Sinkhole Response: 0.0.0.0]
    Verdict -->|Clean| Upstream
    
    Sinkhole --> DB[(SQLite Database WAL Mode)]
    Upstream --> DB
    
    DB --> Dashboard[Vigitra Flask / Waitress SIEM UI :5000]
    DB --> API[Extension & REST API /api/v1]
```

---

## 🚀 Quick Start & Installation

### 1. Prerequisites
- Python 3.10+ (tested up to Python 3.14 on Windows, Linux, and macOS)
- Git

### 2. Clone Repository
```bash
git clone https://github.com/Aneesh-Poniyan/Vigitra.git
cd Vigitra
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the Vigitra Platform
Start both the **Waitress Production Web Server** and the **UDP DNS Proxy**:

```bash
python run_fast.py
```

*Or via Python launcher on Windows:*
```powershell
py run_fast.py
```

Console Output:
```text
=================================================================
      VIGITRA CYBERSECURITY PLATFORM — AUTONOMOUS DNS SIEM
=================================================================
[SYSTEM] Starting Vigitra API Server (Waitress)...
 -> Vigitra Dashboard UI: http://localhost:5000
 -> Health check endpoint: http://localhost:5000/api/health
 -> API Manifest:          http://localhost:5000/api/manifest
[ThreatEngine] Loaded 163,575 domains into fast blocklist.
[ThreatEngine] Loaded 13 domains into whitelist.
[ThreatEngine] Models loaded successfully
[SYSTEM] Starting Vigitra DNS Proxy Server on UDP port 5054...
```

Open your browser at **[http://localhost:5000](http://localhost:5000)** to view the dashboard!

---

## 🧪 Testing the Detection Engine

Run the automated test battery to evaluate the threat engine across 22 test domains spanning all threat categories:

```bash
python test_engine.py
```

Expected result:
```text
====================================================================================================
  Vigitra - Full Threat Engine Test Suite
====================================================================================================
DOMAIN                                        EXPECTED      SCORE  TYPE                LAT  REASON
----------------------------------------------------------------------------------------------------
  [OK] google.com                                  SAFE            0.0  CLEAN             0.0ms  Whitelisted domain
  [OK] github.com                                  SAFE            0.0  CLEAN             0.0ms  Whitelisted domain
  [OK] paypa1-secure-login.xyz                     MALICIOUS     100.0  THREAT_INTEL      0.0ms  Matched known malicious OSINT blocklist
  [OK] amazon-login-help.ru                        MALICIOUS      96.0  DGA              83.7ms  DGA probability 98% | Phishing key
  [OK] rn8kxm21pz.biz                              MALICIOUS      84.0  DGA              59.5ms  DGA probability 96%
  [OK] cD93ZXJzaGVsbCBoYWNrZXI.evil.com            MALICIOUS     100.0  THREAT_INTEL      0.0ms  Matched known malicious OSINT blocklist
----------------------------------------------------------------------------------------------------
  Results:     22/22 correct (100%)
  Avg latency: 49.55ms
====================================================================================================
```

---

## 📡 REST API & Integration

All JSON endpoints provide a standardized response envelope:

```json
{
  "ok": true,
  "version": "1.0.0",
  "timestamp": "2026-10-12T03:59:11.880305Z",
  "data": { ... }
}
```

### Key Endpoints

| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Service uptime and SQLite DB connectivity check | None |
| `GET` | `/api/manifest` | Machine-readable API discovery for browser extensions | None |
| `GET` | `/api/stats` | Aggregated threat counts (DGA, Tunneling, Phishing, Total) | `X-Vigitra-Key` |
| `GET` | `/api/alerts` | Latest flagged high-severity security incidents | `X-Vigitra-Key` |
| `GET` | `/api/queries` | Paginated raw DNS query access with client IPs and scores | `X-Vigitra-Key` |
| `POST` | `/api/analyze_domain` | Deep multi-model analysis of any input domain | `X-Vigitra-Key` |

*Default development API Key:* `vigitra_dev_key_x9f2` (configurable via `.env`).

---

## 📁 Repository Structure

```text
├── app.py                      # Flask backend API server with CORS & rate-limiting
├── dns_server.py               # UDP DNS proxy server with upstream resolution & sinkholing
├── threat_engine.py            # Core ML detection engine & feature orchestrator
├── features.py                 # Feature extraction (entropy, Levenshtein, TLD risk)
├── run_fast.py                 # High-performance production launcher (Waitress + DNS)
├── test_engine.py              # 22-domain verification test suite
├── attack_simulator.py         # Live attack traffic generator for demo evaluation
├── feed_updater.py             # OSINT threat feed background updater (URLhaus, OpenPhish)
├── models/
│   ├── dga_rf_model.pkl        # Pre-trained Random Forest DGA model
│   └── tunneling_iso_model.pkl # Pre-trained Isolation Forest Anomaly model
├── templates/
│   ├── index.html              # Liquid Glass SIEM dashboard
│   ├── queries.html            # Master query log interface
│   ├── threats.html            # Threat intelligence database viewer
│   └── settings.html           # Engine policy & threshold settings
├── static/
│   ├── css/                    # Custom CSS design tokens & animations
│   └── js/                     # Real-time WebSocket/polling charts & toast engine
├── docs/
│   └── screenshots/            # HD screenshots for repository documentation
└── requirements.txt            # Python dependencies
```

---

## 🎓 Project Note

Developed as a personal learning and portfolio project in autonomous DNS threat detection, machine learning, and SIEM architectures.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <strong>Vigitra</strong> — Developed by <a href="https://github.com/Aneesh-Poniyan">Aneesh Poniyan</a><br>
  <em>Personal Cybersecurity & Machine Learning Engineering Project</em>
</p>
