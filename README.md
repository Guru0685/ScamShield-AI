<<<<<<< HEAD
# 🛡️ ScamShield AI – Real-Time Scam Detection & Threat Intelligence Platform

<p align="center">
  <strong>Detect scams. Analyze threats. Connect suspicious activities.</strong>
</p>

<p align="center">
  An AI-powered platform for scam message detection, URL threat analysis, risk assessment, and scam network intelligence.
</p>

---

## 🚀 Overview

**ScamShield AI** is an AI-powered scam detection and threat intelligence platform designed to help users identify suspicious messages, investigate potentially malicious URLs, assess scam-related risks, and explore connections between reported suspicious activities.

The platform combines Machine Learning, rule-based risk assessment, URL reputation analysis, and network intelligence into an interactive investigation dashboard.

It aims to make digital threat investigation more understandable through explainable indicators, visual analytics, and connected report analysis.

## ✨ Key Features

### 1. AI-Based Message Detection
- SMS spam classification using TF-IDF and Logistic Regression.
- Text preprocessing and feature extraction.
- Classification of messages as spam or legitimate.
- ML prediction results and supporting analysis.

### 2. Risk Assessment Engine
- Rule-based scam risk scoring.
- Detection of suspicious message patterns.
- Identification of risk indicators.
- Risk-level classification.
- Actionable safety recommendations.

### 3. URL Threat Analysis
- Suspicious URL analysis.
- URL reputation checking using VirusTotal API v3.
- Retrieval of available threat intelligence information.
- Identification of potentially malicious links.

### 4. Scam Network Intelligence
- Interactive network visualization using NetworkX.
- Identification of shared suspicious indicators.
- Connections between related reports.
- Investigation of suspicious entities.

### 5. Campaign Intelligence
- Groups reports connected through shared indicators.
- Helps investigate potentially related scam activities.
- Displays connected reports for further analysis.
- Supports investigation of patterns across multiple submissions.

### 6. Interactive Dashboard
- Scam report statistics and analytics.
- Risk distribution visualizations.
- Recent reports and investigation details.
- Interactive charts and network graphs.
- PDF investigation report generation.

## 🧠 Machine Learning Model

The message classification module uses a Machine Learning pipeline based on:

| Component | Technology |
|---|---|
| Text preprocessing | TF-IDF Vectorizer |
| Classification algorithm | Logistic Regression |
| ML framework | Scikit-learn |
| Dataset | SMS Spam Collection |
| Model serialization | Joblib |

**Reported accuracy: 97.97%**

This accuracy was obtained on the project's held-out SMS classification dataset. It should not be interpreted as guaranteed real-world scam detection accuracy.

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn, TF-IDF, Logistic Regression |
| Backend | FastAPI |
| Frontend | Streamlit |
| Database | SQLite, SQLAlchemy |
| Data Processing | Pandas, NumPy |
| Network Analysis | NetworkX |
| Visualization | Matplotlib, Plotly |
| Threat Intelligence | VirusTotal API v3 |
| Testing | Pytest |
| Model Storage | Joblib |

## 🏗️ Project Structure

```text
ScamShield-AI/
│
├── backend/          # Backend services and database
├── data/             # Project datasets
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

Activate the environment:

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

### 5. Configure VirusTotal API

Configure your VirusTotal API key using the environment variable or configuration method expected by the application.

Never upload API keys, passwords, or other private credentials to GitHub.

## ▶️ Running the Application

ScamShield AI includes a FastAPI backend and a Streamlit frontend.

### Start the FastAPI backend

```bash
uvicorn backend.main:app --reload
```

### Access API documentation

Open the following address in your browser:

```text
http://127.0.0.1:8000/docs
```

### Start the Streamlit frontend

```bash
streamlit run frontend/app.py
```

Check the actual entry-point filenames in your project folders before running these commands.

## 🔌 API Endpoints

The backend includes the following API endpoints:

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/analyze` | Analyze a submitted message |
| GET | `/api/reports/` | Retrieve submitted reports |
| GET | `/api/reports/{report_id}` | Retrieve a specific report |
| GET | `/api/reports/stats/summary` | Retrieve report statistics |

Interactive API documentation is available through FastAPI Swagger UI at `/docs` when the backend is running.

## 🧪 Testing

Run the project tests using:

```bash
pytest
```

## 🔮 Future Improvements

- Advanced NLP and transformer-based scam detection.
- Improved multilingual scam message classification.
- Additional real-time threat intelligence integrations.
- Enhanced explainable AI capabilities.
- Advanced scam campaign correlation.
- Improved investigation and reporting workflows.

## ⚠️ Disclaimer

ScamShield AI is an educational and investigative assistance project.

Its predictions, risk scores, and network associations are not proof that a message, URL, report, or person is malicious. Users should independently verify suspicious activity through trusted channels.

## 👥 Team – Multiverse Minds

ScamShield AI was developed collaboratively by **Team Multiverse Minds**, a two-member project team.

## 📌 Project Information

| Detail | Information |
|---|---|
| Project Name | ScamShield AI |
| Project Domain | Artificial Intelligence, Machine Learning & Cybersecurity |
| Project Type | AI-Powered Scam Detection Platform |
| Team Name | Multiverse Minds |
| Team Size | 2 Members |
| Repository | [ScamShield AI on GitHub](https://github.com/Guru0685/ScamShield-AI) |

---

<p align="center">
  <strong>Built collaboratively by Team Multiverse Minds.</strong>
</p>

<p align="center">
  <em>Building safer digital experiences through AI and Machine Learning.</em>
</p>
=======
# 🛡️ ScamShield AI – Real-Time Scam Detection & Threat Intelligence Platform

<p align="center">
  <strong>Detect scams. Analyze threats. Connect suspicious activities.</strong>
</p>

<p align="center">
  An AI-powered platform for scam message detection, URL threat analysis, risk assessment, and scam network intelligence.
</p>

---

## 🚀 Overview

**ScamShield AI** is an AI-powered scam detection and threat intelligence platform designed to help users identify suspicious messages, investigate potentially malicious URLs, assess scam-related risks, and explore connections between reported suspicious activities.

The platform combines Machine Learning, rule-based risk assessment, URL reputation analysis, and network intelligence into an interactive investigation dashboard.

It aims to make digital threat investigation more understandable through explainable indicators, visual analytics, and connected report analysis.

## ✨ Key Features

### 1. AI-Based Message Detection
- SMS spam classification using TF-IDF and Logistic Regression.
- Text preprocessing and feature extraction.
- Classification of messages as spam or legitimate.
- ML prediction results and supporting analysis.

### 2. Risk Assessment Engine
- Rule-based scam risk scoring.
- Detection of suspicious message patterns.
- Identification of risk indicators.
- Risk-level classification.
- Actionable safety recommendations.

### 3. URL Threat Analysis
- Suspicious URL analysis.
- URL reputation checking using VirusTotal API v3.
- Retrieval of available threat intelligence information.
- Identification of potentially malicious links.

### 4. Scam Network Intelligence
- Interactive network visualization using NetworkX.
- Identification of shared suspicious indicators.
- Connections between related reports.
- Investigation of suspicious entities.

### 5. Campaign Intelligence
- Groups reports connected through shared indicators.
- Helps investigate potentially related scam activities.
- Displays connected reports for further analysis.
- Supports investigation of patterns across multiple submissions.

### 6. Interactive Dashboard
- Scam report statistics and analytics.
- Risk distribution visualizations.
- Recent reports and investigation details.
- Interactive charts and network graphs.
- PDF investigation report generation.

## 🧠 Machine Learning Model

The message classification module uses a Machine Learning pipeline based on:

| Component | Technology |
|---|---|
| Text preprocessing | TF-IDF Vectorizer |
| Classification algorithm | Logistic Regression |
| ML framework | Scikit-learn |
| Dataset | SMS Spam Collection |
| Model serialization | Joblib |

**Reported accuracy: 97.97%**

This accuracy was obtained on the project's held-out SMS classification dataset. It should not be interpreted as guaranteed real-world scam detection accuracy.

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn, TF-IDF, Logistic Regression |
| Backend | FastAPI |
| Frontend | Streamlit |
| Database | SQLite, SQLAlchemy |
| Data Processing | Pandas, NumPy |
| Network Analysis | NetworkX |
| Visualization | Matplotlib, Plotly |
| Threat Intelligence | VirusTotal API v3 |
| Testing | Pytest |
| Model Storage | Joblib |

## 🏗️ Project Structure

```text
ScamShield-AI/
│
├── backend/          # Backend services and database
├── data/             # Project datasets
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

Activate the environment:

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

### 5. Configure VirusTotal API

Configure your VirusTotal API key using the environment variable or configuration method expected by the application.

Never upload API keys, passwords, or other private credentials to GitHub.

## ▶️ Running the Application

ScamShield AI includes a FastAPI backend and a Streamlit frontend.

### Start the FastAPI backend

```bash
uvicorn backend.main:app --reload
```

### Access API documentation

Open the following address in your browser:

```text
http://127.0.0.1:8000/docs
```

### Start the Streamlit frontend

```bash
streamlit run frontend/app.py
```

Check the actual entry-point filenames in your project folders before running these commands.

## 🔌 API Endpoints

The backend includes the following API endpoints:

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/analyze` | Analyze a submitted message |
| GET | `/api/reports/` | Retrieve submitted reports |
| GET | `/api/reports/{report_id}` | Retrieve a specific report |
| GET | `/api/reports/stats/summary` | Retrieve report statistics |

Interactive API documentation is available through FastAPI Swagger UI at `/docs` when the backend is running.

## 🧪 Testing

Run the project tests using:

```bash
pytest
```

## 🔮 Future Improvements

- Advanced NLP and transformer-based scam detection.
- Improved multilingual scam message classification.
- Additional real-time threat intelligence integrations.
- Enhanced explainable AI capabilities.
- Advanced scam campaign correlation.
- Improved investigation and reporting workflows.

## ⚠️ Disclaimer

ScamShield AI is an educational and investigative assistance project.

Its predictions, risk scores, and network associations are not proof that a message, URL, report, or person is malicious. Users should independently verify suspicious activity through trusted channels.

## 👥 Team – Multiverse Minds

ScamShield AI was developed collaboratively by **Team Multiverse Minds**, a two-member project team.

## 📌 Project Information

| Detail | Information |
|---|---|
| Project Name | ScamShield AI |
| Project Domain | Artificial Intelligence, Machine Learning & Cybersecurity |
| Project Type | AI-Powered Scam Detection Platform |
| Team Name | Multiverse Minds |
| Team Size | 2 Members |
| Repository | [ScamShield AI on GitHub](https://github.com/Guru0685/ScamShield-AI) |

---

<p align="center">
  <strong>Built collaboratively by Team Multiverse Minds.</strong>
</p>

<p align="center">
  <em>Building safer digital experiences through AI and Machine Learning.</em>
</p>
>>>>>>> origin/main
