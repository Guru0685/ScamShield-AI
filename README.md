# 🛡️ ScamShield AI – Real-Time Scam Detection & Threat Intelligence Platform

\<p align="center">   \<strong>Detect scams. Analyze threats. Connect suspicious activities.\</strong> \</p>

\<p align="center">   An AI-powered platform designed to identify suspicious messages, analyze URLs, assess risk, and visualize connections between reported scam indicators. \</p>

---

## 🚀 Overview

**ScamShield AI** is an AI-powered scam detection and threat intelligence platform that combines Machine Learning, rule-based risk assessment, URL reputation analysis, and network intelligence to help users investigate potential scams.

The platform analyzes suspicious messages and URLs, identifies risk indicators, and connects related reports through shared information such as URLs, phone numbers, and email addresses.

It provides an interactive dashboard for reviewing analysis results, exploring suspicious networks, and understanding potential scam campaigns.

## ✨ Key Features

### 1. AI-Based Message Detection

- SMS spam classification using TF-IDF and Logistic Regression.
- Text preprocessing and feature extraction.
- Prediction of spam and legitimate messages.
- Risk indicators and analysis results.

### 2. Risk Assessment Engine

- Rule-based scam risk scoring.
- Identification of suspicious patterns and indicators.
- Risk-level classification.
- Actionable safety recommendations.

### 3. URL Threat Analysis

- Suspicious URL analysis.
- URL reputation checking through VirusTotal API v3.
- Threat information retrieval from available reports.
- Identification of potentially malicious links.

### 4. Scam Network Intelligence

- Network visualization using NetworkX.
- Identification of shared suspicious indicators.
- Connections between related reports.
- Interactive investigation of suspicious entities.

### 5. Campaign Intelligence

- Groups reports connected through shared indicators.
- Helps investigate potentially related scam activity.
- Displays connected reports for further analysis.

### 6. Interactive Dashboard

- Scam report statistics and analytics.
- Risk distribution visualizations.
- Recent submissions and investigation details.
- Interactive charts and network graphs.
- PDF investigation report generation.

## 🧠 Machine Learning Model

The message classification module uses:

| Component           | Technology          |
| ------------------- | ------------------- |
| Text processing     | TF-IDF Vectorizer   |
| Classification      | Logistic Regression |
| ML framework        | Scikit-learn        |
| Dataset             | SMS Spam Collection |
| Model serialization | Joblib              |

**Reported model accuracy: 97.97%** on the project's held-out SMS classification dataset.

This result applies to that evaluation dataset and should not be interpreted as guaranteed real-world scam detection accuracy.

## 🛠️ Technology Stack

| Category             | Technologies                              |
| -------------------- | ----------------------------------------- |
| Programming Language | Python                                    |
| Machine Learning     | Scikit-learn, TF-IDF, Logistic Regression |
| Backend              | FastAPI                                   |
| Frontend             | Streamlit                                 |
| Database             | SQLite, SQLAlchemy                        |
| Data Processing      | Pandas, NumPy                             |
| Network Analysis     | NetworkX, PyVis                           |
| Visualization        | Matplotlib, Plotly                        |
| Threat Intelligence  | VirusTotal API v3                         |
| Testing              | Pytest                                    |
| Model Storage        | Joblib                                    |

## 🏗️ Project Structure

```text
ScamShield-AI/
│
├── backend/          # Backend services and database
├── data/
│   └── raw/          # Raw datasets
├── detection/        # Scam detection and risk analysis
├── frontend/         # Streamlit interface
├── models/           # Trained ML models
├── network/          # Scam network intelligence
├── routes/           # API routes
├── tests/            # Project tests
├── training/         # Model training scripts
│
├── requirements.txt
├── LICENSE
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later
- Git
- pip

### 1. Clone the repository

```bash
git clone https://github.com/Guru0685/ScamShield-AI.git
```

### 2. Navigate to the project directory

```bash
cd ScamShield-AI
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

**Windows**

```bash
venv\Scripts\activate
```

**Linux / macOS**

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure API credentials

Configure your VirusTotal API key using the environment variable or configuration method expected by the application.

Do not commit API keys, passwords, database credentials, or other secrets to GitHub.

## ▶️ Running the Application

The project contains a FastAPI backend and Streamlit frontend.

**Start the backend:**

```bash
uvicorn backend.main:app --reload
```

**Open the API documentation:**

```text
http://127.0.0.1:8000/docs
```

**Start the Streamlit frontend:**

```bash
streamlit run frontend/app.py
```

Check the actual Streamlit entry-point filename in the `frontend/` directory before running the command.

## 🔌 API Endpoints

The backend provides analysis and report-management endpoints.

| Method | Endpoint                     | Purpose                     |
| ------ | ---------------------------- | --------------------------- |
| POST   | `/api/analyze`               | Analyze a submitted message |
| GET    | `/api/reports/`              | Retrieve reports            |
| GET    | `/api/reports/{report_id}`   | Retrieve a specific report  |
| GET    | `/api/reports/stats/summary` | Retrieve report statistics  |

Interactive API documentation is available through FastAPI Swagger UI at `/docs` when the backend is running.

## 🧪 Testing

Run the project tests using:

```bash
pytest
```

## 🔮 Future Improvements

- Advanced NLP and transformer-based scam detection.
- Improved multilingual scam message classification.
- Real-time threat intelligence integrations.
- Enhanced explainable AI capabilities.
- More advanced scam campaign correlation.
- Improved reporting and investigation workflows.

## ⚠️ Disclaimer

ScamShield AI is an educational and investigative assistance project. Its predictions, risk scores, and network associations are not proof that a message, URL, report, or person is malicious. Always verify suspicious activity through trusted channels.

## 👨‍💻 Project Information

**Project:** ScamShield AI – Real-Time Scam Detection & Threat Intelligence

**Domain:** Artificial Intelligence | Machine Learning | Cybersecurity

**GitHub:** [https://github.com/Guru0685/ScamShield-AI](https://github.com/Guru0685/ScamShield-AI)

---

\<p align="center">   \<strong>Built with Python, Machine Learning, and a focus on safer digital communication.\</strong> \</p>
