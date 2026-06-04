# Backend

FastAPI service for URL-only phishing risk analysis. The API loads `backend/models/phishing_url_model.joblib` when available and otherwise runs a clearly labelled fallback heuristic.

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

