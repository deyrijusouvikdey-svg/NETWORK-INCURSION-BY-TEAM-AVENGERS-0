# SentinelAI - AI-Powered Network Intrusion Detection System (NIDS)

![SentinelAI Banner](https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=1200&q=80)

**SentinelAI** is an enterprise-grade, production-style, AI-powered Network Intrusion Detection System (NIDS). The platform analyzes live and batch network-flow telemetry using trained Machine Learning models (Random Forest / Gradient Boosting), computes deterministic 0–100 risk scores, provides transparent Explainable AI (XAI) feature importance breakdowns (*"Why was this flagged?"*), and presents insights through an advanced cybersecurity dashboard with interactive 3D WebGL network visualizations.

---

## 🚀 Key Features

- **Trained Machine Learning Pipeline**: Scikit-Learn Random Forest and Gradient Boosting classifiers trained on 12,000+ benchmark network flow records adhering to standard **CIC-IDS / NSL-KDD** telemetry distributions.
- **Multi-Class Threat Classification**:
  - `Normal Traffic` (Safe, balanced duplex flows)
  - `Port Scan` (Sequential destination port reconnaissance)
  - `DoS / DDoS Flood` (Volumetric packet/byte rate exhaustion)
  - `Brute Force Attempt` (Authentication port stuffing on SSH/RDP)
  - `Botnet / C2 Beaconing` (Periodic socket beacons to Command & Control)
  - `Protocol Anomaly` (Non-RFC malformed TCP flag combinations)
- **Deterministic 0–100 Risk Engine**: Normalized risk scores combining model class severity weights, probability confidence, and volumetric threshold multipliers into defined tiers (**LOW**, **MODERATE**, **HIGH**, **CRITICAL**).
- **Explainable AI (XAI)**: *"Why was this flagged?"* diagnostic engine comparing observed telemetry values against statistical benign baselines.
- **3D Interactive WebGL Network Graph**: Hardware-accelerated Three.js canvas dynamically reacting to security states (calm pulse on Safe, amber highlighting on Probes, pulsing crimson shockwaves on Critical Intrusions).
- **Manual & CSV Batch Analysis**: Single-flow manual testing sandbox with 1-click realistic demo presets + bulk CSV upload for batch inference and downloadable audit reports.
- **Security Alerts & Triage Center**: Multi-level triage workflow (**NEW** → **IN_REVIEW** → **RESOLVED** / **DISMISSED**) with actionable SecOps playbooks.
- **Enterprise Authentication & PostgreSQL Support**: Salted BCrypt password hashing, JWT session security, SQLAlchemy 2.0 ORM with PostgreSQL support and an automatic SQLite fallback for zero-config instant local execution.

---

## 🏛️ System Architecture

```
User Input / Authorized Network Data
               ↓
    Frontend React Dashboard
               ↓
   FastAPI REST API Gateway
               ↓
Data Validation & Feature Preprocessing
               ↓
  Scikit-Learn ML Model Pipeline
               ↓
Prediction & Risk Calculation Engine
               ↓
 Explainable AI (XAI) Attribution
               ↓
     Database ORM Logging
               ↓
   Security Alert & SecOps Playbook
               ↓
 Interactive 3D & Analytics Visualization
```

---

## 📂 Project Structure

```
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── auth.py             # User registration, login, profile routes
│   │   │   ├── analysis.py         # Single prediction, CSV upload, history
│   │   │   ├── dashboard.py        # Telemetry aggregation & trends
│   │   │   ├── alerts.py           # Security incident triage
│   │   │   └── model_info.py       # Real ML evaluation metrics & retraining
│   │   ├── core/
│   │   │   ├── config.py           # Application settings & CORS
│   │   │   └── security.py         # BCrypt hashing & JWT token handling
│   │   ├── database/
│   │   │   └── session.py          # SQLAlchemy engine & session factory
│   │   ├── models/
│   │   │   └── database_models.py  # User, Analysis, Alert, UploadedFile tables
│   │   ├── schemas/
│   │   │   ├── user.py             # Pydantic auth schemas
│   │   │   ├── analysis.py         # Network flow input & prediction schemas
│   │   │   ├── alert.py            # Alert response & update schemas
│   │   │   └── dashboard.py        # Dashboard summary response schemas
│   │   ├── services/
│   │   │   ├── ml_service.py       # Inference singleton & feature explainer
│   │   │   ├── risk_service.py     # Deterministic 0-100 risk scoring engine
│   │   │   ├── alert_service.py    # Autonomous alert generator
│   │   │   └── demo_service.py     # Seeded realistic attack scenarios
│   │   ├── ml/
│   │   │   ├── preprocess.py       # Feature encoding & baseline statistics
│   │   │   ├── train_model.py      # Benchmark training & evaluation script
│   │   │   ├── model.joblib        # Serialized best trained model artifact
│   │   │   └── model_metrics.json  # Stored evaluation metrics metadata
│   │   └── main.py                 # FastAPI application entrypoint & startup seed
│   ├── requirements.txt
│   ├── test_backend.py             # Full end-to-end backend test suite
│   └── .env.example
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── 3d/
│   │   │   │   └── NetworkCanvas3D.jsx       # Three.js 3D WebGL visualizer
│   │   │   ├── SecurityScoreGauge.jsx        # Circular animated risk gauge
│   │   │   ├── DashboardCard.jsx             # Key metric KPI cards
│   │   │   ├── PredictionResultModal.jsx     # Deep AI inspection modal
│   │   │   ├── ExplainabilityPanel.jsx       # "Why was this flagged?" breakdown
│   │   │   ├── ActionRecommendationCard.jsx  # SecOps mitigation playbooks
│   │   │   ├── DemoPresetSelector.jsx        # 1-click test scenario loader
│   │   │   ├── AlertBadge.jsx                # Severity and status badges
│   │   │   ├── Navbar.jsx                    # Top brand header & user menu
│   │   │   └── Sidebar.jsx                   # SOC navigation drawer
│   │   ├── context/
│   │   │   └── AuthContext.jsx               # JWT state provider
│   │   ├── layouts/
│   │   │   └── DashboardLayout.jsx           # Master dashboard layout
│   │   ├── pages/
│   │   │   ├── LandingPage.jsx               # Hero, 3D visualizer, workflow
│   │   │   ├── LoginPage.jsx                 # User login + 1-click demo fill
│   │   │   ├── RegisterPage.jsx              # Analyst registration
│   │   │   ├── ForgotPasswordPage.jsx        # Password reset simulation
│   │   │   ├── DashboardPage.jsx             # Real-time telemetry dashboard
│   │   │   ├── AnalysisPage.jsx              # Manual flow input & CSV upload
│   │   │   ├── HistoryPage.jsx               # Searchable historical audits
│   │   │   ├── AlertsPage.jsx                # Security incident triage center
│   │   │   ├── ModelMetricsPage.jsx          # Transparent ML evaluation metrics
│   │   │   └── SettingsPage.jsx              # API keys & risk threshold configs
│   │   ├── services/
│   │   │   ├── apiClient.js                  # Axios instance with JWT interceptor
│   │   │   ├── authService.js
│   │   │   ├── analysisService.js
│   │   │   ├── dashboardService.js
│   │   │   ├── alertService.js
│   │   │   └── modelService.js
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── package.json
│   ├── vite.config.js
│   ├── tailwind.config.js
│   └── postcss.config.js
│
├── sample_network_telemetry.csv              # Test dataset for CSV batch analysis
├── start_backend.bat                         # 1-click backend start script
├── start_frontend.bat                        # 1-click frontend start script
├── start_all.bat                             # 1-click full platform launcher
└── README.md
```

---

## ⚡ Quick Start Guide

### Option 1: 1-Click Launch (Windows)

Simply double-click:
```cmd
start_all.bat
```
This automatically launches the FastAPI backend on `http://localhost:8000` and the React frontend on `http://localhost:5173`.

---

### Option 2: Manual Setup

#### 1. Backend Setup

```bash
# Navigate to backend directory
cd backend

# Create & activate Python virtual environment
python -m venv venv
venv\Scripts\activate       # On Windows
# source venv/bin/activate  # On Linux/macOS

# Install dependencies
pip install -r requirements.txt

# (Optional) Retrain ML Model & verify evaluation metrics
python app/ml/train_model.py

# Run end-to-end verification test suite
python test_backend.py

# Start FastAPI development server
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Backend will be active at: `http://127.0.0.1:8000`  
Interactive Swagger API Documentation: `http://127.0.0.1:8000/docs`

#### 2. Frontend Setup

```bash
# Navigate to frontend directory
cd frontend

# Install packages
npm install

# Start Vite development server
npm run dev
```

Frontend will be active at: `http://localhost:5173`

---

## 🔑 Default Demo Analyst Account

For instant testing, pre-configured credentials are ready:

- **Email**: `admin@sentinelai.io`
- **Password**: `Sentinel@2026`
- *(A "Auto-Fill" button is also available on the Login page)*

---

## 📊 Telemetry Feature Schema

| Feature Name | Type | Description |
| :--- | :--- | :--- |
| `protocol` | String | Transport protocol (`TCP`, `UDP`, `ICMP`) |
| `src_port` | Integer | Client source ephemeral port (0–65535) |
| `dst_port` | Integer | Target server service port (0–65535) |
| `flow_duration_ms` | Float | Total connection lifecycle duration (ms) |
| `total_fwd_packets` | Integer | Packets transmitted from source to destination |
| `total_bwd_packets` | Integer | Packets transmitted from destination to source |
| `total_fwd_bytes` | Integer | Total payload and header bytes forwarded |
| `total_bwd_bytes` | Integer | Total payload and header bytes backwarded |
| `packet_rate_per_sec` | Float | Aggregate packet transmission velocity |
| `byte_rate_per_sec` | Float | Aggregate bandwidth transmission rate (B/s) |
| `syn_flag_count` | Integer | TCP SYN connection initiation flags |
| `ack_flag_count` | Integer | TCP ACK handshake confirmation flags |
| `fin_flag_count` | Integer | TCP FIN graceful teardown flags |
| `rst_flag_count` | Integer | TCP RST abrupt session abort flags |
| `avg_packet_size` | Float | Mean bytes per packet |
| `connection_state_rate` | Float | Ratio of completed 3-way handshakes (0.0–1.0) |

---

## 🧮 Deterministic Risk Scoring Formula

The Risk Score (0–100) is calculated deterministically through:

\[
\text{Risk Score} = \min\left(100, \max\left(0, \text{Base Severity} \times \text{Confidence Multiplier} + \text{Volumetric Modifiers}\right)\right)
\]

- **Base Class Severities**:
  - `Normal Traffic`: 12.0
  - `Protocol Anomaly`: 48.0
  - `Port Scan`: 68.0
  - `Brute Force Attempt`: 76.0
  - `Botnet / C2 Beaconing`: 84.0
  - `DoS / DDoS Flood`: 94.0
- **Risk Tiers**:
  - `0 – 30`: **LOW RISK** (Normal operation, baseline monitoring)
  - `31 – 60`: **MODERATE RISK** (Anomalous protocol probes, capture PCAP)
  - `61 – 80`: **HIGH RISK** (Port scans, brute-force, trigger IP rate limits & MFA)
  - `81 – 100`: **CRITICAL RISK** (Volumetric floods, C2 beaconing, isolate host & activate BGP scrubbing)

---

## 🛡️ Security & Ethical Disclaimer

SentinelAI provides automated machine-learning-assisted network threat risk assessment to support SOC analysts and security engineers. Machine learning predictions represent statistical likelihoods and do not constitute a definitive or certified security conclusion. Human verification is recommended before committing firewall blocking rules or executing hostile mitigation procedures.
