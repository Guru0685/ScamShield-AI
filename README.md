# 🛡️ ScamShield AI – Persistent Learning Scam Investigation Agent

<p align="center">
  <strong>Detect scams. Remember tactics. Learn from every user correction.</strong>
</p>

<p align="center">
  Upgraded for <strong>HackwithHyderabad 4.0: "AI Agents That Learn Using Hindsight"</strong> — combining Scikit-learn ML, rule heuristics, VirusTotal threat intelligence, NetworkX campaign graphs, Groq agentic reasoning, and Vectorize Hindsight long-term memory.
</p>

---

## 🚀 Overview

**ScamShield AI** is a scam detection and threat intelligence platform that moves beyond stateless classification. Every analyzed message, extracted entity (UPI IDs, phone numbers, domains, URLs, emails), and user feedback correction is retained in **Vectorize Hindsight** (`retain -> recall -> reflect`), enabling a **Groq-powered investigation agent** to recognize evolving scam variants and avoid repeated false alarms.

If `HINDSIGHT_API_KEY` or `GROQ_API_KEY` is unavailable or unreachable, ScamShield AI gracefully falls back to a local SQLite memory bank and deterministic heuristic synthesis so live demos never crash.

---

## 🧠 Architecture: How Learning Works

1. **Multi-Signal Detection (`detection/`, `backend/indicator_extractor.py`)**
   - TF-IDF + Logistic Regression spam classifier (`models/scam_model.pkl`).
   - Rule-based urgency, credential, payment, and prize-bait scoring.
   - Automatic extraction of URLs, domains, **UPI IDs** (e.g., `@okaxis`, `@ybl`, `@paytm`), emails, and phone numbers.
   - Optional VirusTotal API v3 URL reputation lookup (`detection/virustotal_checker.py`).
2. **Hindsight Memory Layer (`backend/hindsight_memory.py`)**
   - `recall_threat_context(bank_id, message, extracted_entities)` via `client.recall(...)` retrieves past scam tactics, shared attacker entities, and user corrections.
   - `retain_scam_episode(bank_id, analysis_result, user_feedback)` via `client.retain(...)` stores structured episodes and feedback lessons in isolated memory banks (`scamshield-prod` vs `scamshield-blank-demo`).
   - `reflect_threat_patterns(bank_id, query)` via `client.reflect(...)` synthesizes consolidated campaign intelligence and emerging scam playbooks.
3. **Groq Investigation Agent (`backend/investigator_agent.py`)**
   - Combines ML + rules + VirusTotal + Hindsight recalled memories using `groq` (`openai/gpt-oss-120b` or `qwen/qwen3-32b`) to output an explainable verdict (`SCAM` / `SUSPICIOUS` / `SAFE`), confidence score, risk score, and explicit **Memory Citations**.

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.10+
- Git & pip

### 1. Clone & Create Virtual Environment
```bash
git clone https://github.com/Guru0685/ScamShield-AI.git
cd ScamShield-AI
python -m venv venv
```

Activate on Windows:
```powershell
venv\Scripts\activate
```

Activate on Linux / macOS:
```bash
source venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env` and set your keys:
```bash
cp .env.example .env
```

- **Option A: Hindsight Cloud**
  - Set `HINDSIGHT_BASE_URL=https://api.hindsight.vectorize.io`
  - Set `HINDSIGHT_API_KEY=<your-hindsight-key>`
- **Option B: Local Hindsight Docker**
  ```bash
  docker run -p 8888:8888 ghcr.io/vectorize-io/hindsight:latest
  ```
  Then set `HINDSIGHT_BASE_URL=http://localhost:8888` in `.env`.
- **Groq LLM & VirusTotal**
  - Set `GROQ_API_KEY=<your-groq-key>` and `GROQ_MODEL=openai/gpt-oss-120b` (or `qwen/qwen3-32b`).
  - Set `VIRUSTOTAL_API_KEY=<your-virustotal-key>` (or configure `.streamlit/secrets.toml`).

### 4. Initialize Database (if starting fresh)
```bash
python -m backend.init_db
```

---

## ▶️ Running the Application

Start the FastAPI backend:
```bash
uvicorn backend.main:app --reload
```
API docs are available at `http://127.0.0.1:8000/docs`.

Start the Streamlit frontend in a second terminal:
```bash
streamlit run frontend/app.py
```

---

## 🔌 Key API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/analyze` | Run ML + rules + optional VirusTotal + Hindsight `recall()` + Groq agent + automatic `retain()` |
| `POST` | `/api/feedback` | Record user verdict (`safe` / `false_positive` / `scam` / `confirmed_scam`) & immediately `retain()` into Hindsight |
| `GET` | `/api/memory/insights` | Run Hindsight `reflect()` to synthesize campaign trends, recurring entities, and learning timeline |
| `POST` | `/api/memory/seed` | Seed multi-day Indian scam & safe episodes for live demos |
| `GET` | `/api/reports/` | List community & individual reports |
| `GET` | `/api/reports/{report_id}` | Inspect a specific report, indicators, and NetworkX links |

---

## ⏱️ 60-Second Hackathon Demo Script

1. **Seed Multi-Day Memory (10s):**
   - Open Streamlit -> **Message Analysis**.
   - In the sidebar under **Memory Bank Workspace**, select `scamshield-prod`, then open the **🧠 Live Memory Bank & Learning Timeline** tab and click **🌱 Seed Demo History** to populate realistic multi-day episodes (UPI refund trap using `refund.desk@okaxis`, fake India Post KYC SMS, BlueDart variant, and a user-verified safe university fee portal `portal.university.edu/pay`).
   - Show the **🔮 Consolidated Threat Intelligence (Hindsight reflect())** card summarizing the linked campaign and learned safe-list rule.
2. **Before / After Comparison — Catching an Evolving Scam Variant (20s):**
   - Switch back to the **🔍 Analyze & Compare Memory** tab, click preset **1️⃣ Subtle Courier + Known UPI Variant**, and click **🔍 Run Agentic Investigation**.
   - Point out the side-by-side cards:
     - **Without Memory (Stateless Baseline):** `BASE: SCAM ~85` (0 recalled episodes, no shared entities; ML/rules alone miss it).
     - **With Hindsight Memory (Learned Agent):** `LEARNED: SCAM 92+` — immediately recalls `refund.desk@okaxis` from the seeded Day 2 & Day 5 episodes, populates `shared_entities`, and displays explicit **Memory Citations**.
3. **Before / After Comparison — Eliminating a False Alarm (15s):**
   - Click preset **2️⃣ College Fee Alert (False-Positive Test)** and click **🔍 Run Agentic Investigation**.
   - Show the verdict flip: **Without Memory** outputs `BASE: SUSPICIOUS/MEDIUM` (`55/100`) due to urgency/payment/URL triggers, whereas **With Hindsight Memory** outputs `LEARNED: SAFE` (`<15/100`), citing the user's prior `false_positive` correction for `portal.university.edu/pay`.
4. **Live One-Click Teaching (15s):**
   - Paste any new message, click **✅ Mark SAFE (False Positive)** or **🚨 Confirm SCAM (Teach Pattern)** with a short lesson note, then re-run **🔍 Run Agentic Investigation** to show the agent's verdict flip immediately with the new Memory Citation.

---

## 🧪 Testing

Run the test suite with:
```bash
pytest
```
