# PassGuard Setup & Verification Guide

This guide covers local Python setup and Docker deployment across **Windows**, **macOS**, and **Linux**.

---

## Option A: Local Python Virtual Environment (Recommended for Development & Demos)

### Prerequisites
- Python **3.11+** (`python --version`)
- `pip`

### 1. Configure Environment
Copy `.env.example` to `.env`:

**Linux / macOS:**
```bash
cp .env.example .env
```

**Windows PowerShell:**
```powershell
Copy-Item .env.example .env
```

*(Default `PASSGUARD_HIBP_MODE=offline` works 100% offline with the built-in simulated k-Anonymity corpus. Set `PASSGUARD_HIBP_MODE=hybrid` if you have internet access and want live HIBP range lookups with automatic offline fallback.)*

### 2. Create Virtual Environment & Install Dependencies

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

**Windows PowerShell:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Run Automated Tests & Quality Checks
```bash
pytest
ruff check src tests scripts
bandit -r src -q
```

### 4. Start the Web Application
**Linux / macOS:**
```bash
PYTHONPATH=src uvicorn passguard.main:app --host 127.0.0.1 --port 8000
```

**Windows PowerShell:**
```powershell
$env:PYTHONPATH = "src"
uvicorn passguard.main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser.

### 5. Run the Live Demo / Attack Simulator (Optional New Terminal)
```bash
python scripts/demo_simulator.py --reset --delay 0.35
```

---

## Option B: Docker & Docker Compose (One-Command Containerized Setup)

### Prerequisites
- Docker Engine & Docker Compose v2

### Build and Start
```bash
docker compose up --build -d
```

Verify health:
```bash
curl http://127.0.0.1:8000/health
```

Open **`http://127.0.0.1:8000`** in your browser.

Stop containers:
```bash
docker compose down
```

---

## Common Errors & Troubleshooting Checklist

| Symptom | Cause | Quick Fix |
| --- | --- | --- |
| `ModuleNotFoundError: No module named 'passguard'` | `PYTHONPATH` not pointing to `src/` | Run with `PYTHONPATH=src` (Linux/macOS) or `$env:PYTHONPATH="src"` (PowerShell), or `pip install -e .` |
| `uvicorn` fails with port already in use | Another process is bound to `8000` | Change port: `--port 8080` and update `PASSGUARD_CORS_ORIGINS` |
| PowerShell blocks `Activate.ps1` | ExecutionPolicy restriction | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| Live HIBP check shows fallback in `hybrid` mode | No outbound internet or corporate proxy | Expected behavior—PassGuard safely falls back to `offline` simulated k-Anonymity ranges |
| Telemetry view appears empty | Clean initial SQLite DB | Click **Run Attack & Baseline Simulation** in the Telemetry tab or run `scripts/demo_simulator.py` |
