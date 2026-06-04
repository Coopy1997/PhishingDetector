# Backend

FastAPI service for phishing trust scoring. The API combines URL feature extraction, safe live website inspection, and an optional trained model loaded from `backend/models/phishing_url_model.joblib`. If no model exists, it runs a clearly labelled fallback heuristic.

## Run

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Train

```powershell
python training/train_model.py --dataset C:\path\to\urls.csv
```

The CSV must include `url` or `URL`, plus `label`, `Label`, or `status`.

## Inspection

The service checks public HTTP/HTTPS targets with tight timeouts and redirect limits. It blocks private and local network addresses, then inspects reachability, redirects, TLS, common security headers, forms, password fields, external form actions, scripts, links, and page metadata.
