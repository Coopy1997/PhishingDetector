# Phishing Detection AI Web App

![Screenshot placeholder](docs/screenshots/screenshot-placeholder.svg)

A professional portfolio-ready web application based on Cooper Timmins' bachelor thesis, **Developing a Python-Based Deep Learning Model for Phishing Detection**.

The app lets a user paste a URL, click Analyze, and receive a phishing risk prediction with a score, confidence level, probability, URL feature breakdown, and readable explanation. The deployed analyzer is intentionally URL-only: it does not visit websites, scrape pages, call external APIs, or perform security scanning.

## Features

- React, Vite, TypeScript, Tailwind CSS frontend
- FastAPI backend with Pydantic schemas
- URL feature extraction from the submitted text
- ML model loader using Joblib when a trained model exists
- Clearly labelled fallback heuristic when no model file is available
- Analyzer, dashboard, model, and thesis pages
- Thesis result dashboard with comparison cards, table, chart, and image placeholders
- Responsive dark cybersecurity-style interface

## Tech Stack

- Frontend: React, Vite, TypeScript, Tailwind CSS, Recharts, Lucide icons
- Backend: Python, FastAPI, Scikit-learn, Pandas, NumPy, Joblib, Pydantic, Uvicorn
- Machine learning: URL-only feature extractor with Logistic Regression and Random Forest training script

## How It Works

1. The frontend sends the pasted URL text to `POST /api/analyze`.
2. The backend extracts URL-only numerical features such as URL length, HTTPS usage, suspicious keywords, IP address usage, query parameters, special characters, and entropy.
3. If `backend/models/phishing_url_model.joblib` exists, the backend uses that model's phishing probability.
4. If the model file is missing, the backend uses a clearly labelled fallback heuristic so the demo still runs honestly.
5. The probability is converted to a 0-100 risk score and explanation.

## Run Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Run Frontend

```powershell
cd frontend
npm install
npm run dev
```

## Build Frontend

```powershell
cd frontend
npm run build
```

## Train Model

Place a CSV dataset somewhere on your machine with one URL column named `url` or `URL` and one label column named `label`, `Label`, or `status`.

```powershell
cd backend
python training/train_model.py --dataset C:\path\to\urls.csv
```

The script trains Logistic Regression and Random Forest models, compares accuracy, precision, recall, and F1-score, then saves the best model to `backend/models/phishing_url_model.joblib`.

## API Example

```http
POST /api/analyze
Content-Type: application/json

{
  "url": "http://login-verify-account-security.example.com/update?session=12345"
}
```

Example response shape:

```json
{
  "url": "http://login-verify-account-security.example.com/update?session=12345",
  "prediction": "Likely Phishing",
  "risk_score": 72,
  "confidence": "Medium",
  "probability": 0.72,
  "features": {},
  "reasons": ["The URL does not use HTTPS."],
  "model_source": "fallback heuristic",
  "disclaimer": "This tool analyzes URL features only and does not visit the website."
}
```

## Limitations

- This is not a replacement for professional security tools.
- The deployed app analyzes URL text only.
- It does not inspect HTML, screenshots, DNS, reputation feeds, or live website behavior.
- The URL-only model should be evaluated on newer datasets before real-world use.

## Future Improvements

- Raw HTML analysis
- Screenshot analysis
- Email content analysis
- Browser extension
- Real-time security dashboard
- Continuous evaluation on newer phishing datasets

## Author

Cooper Timmins  
Supervisor: Janusz Korniak, PhD

## Portfolio Description

Built a full-stack phishing detection web application based on a bachelor thesis, using a Python FastAPI backend, URL-based ML feature extraction, and a React TypeScript dashboard for explainable phishing risk analysis.
