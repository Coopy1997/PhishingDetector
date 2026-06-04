# LinkScope

![Screenshot placeholder](docs/screenshots/screenshot-placeholder.svg)

LinkScope is a professional phishing detection and link trust platform for checking suspicious URLs before users open them.

The app lets a user paste a URL, run a scan, and receive a trust score, risk score, verdict, technical evidence, and readable explanation. The checker combines URL intelligence with safe live website inspection.

## Product Features

- Clean one-page web experience
- React, Vite, TypeScript, Tailwind CSS frontend
- FastAPI backend with Pydantic schemas
- URL feature extraction from the submitted link
- Live HTTP/HTTPS reachability checks with bounded response reads
- Private-network blocking and redirect-by-redirect target validation
- Redirect, final URL, status code, and content-type inspection
- TLS certificate validation and expiry signal
- HTML form, password field, external form action, script, and link inspection
- Brand impersonation, credential-field, iframe, meta refresh, and risky download signals
- DNS intelligence for A/AAAA, MX, NS, CAA, SPF, and DMARC records
- RDAP domain-age lookup when registration data is available
- Typo-squatting similarity checks against major brand domains
- In-memory scan caching and basic API rate limiting
- Weighted scoring engine with category scores and ranked evidence
- Common security header checks
- ML model loader using Joblib when a trained model exists
- Clearly labelled fallback heuristic when no model file is available
- Executive-style trust report interface
- Responsive polished product-style design

## Tech Stack

- Frontend: React, Vite, TypeScript, Tailwind CSS, Lucide icons
- Backend: Python, FastAPI, Scikit-learn, Pandas, NumPy, Joblib, Pydantic, Uvicorn
- Machine learning: URL feature extractor with Logistic Regression and Random Forest training script

## How It Works

1. The frontend sends the pasted link to `POST /api/analyze`.
2. The backend extracts URL features such as length, HTTPS usage, keywords, IP address usage, query parameters, special characters, and entropy.
3. The backend resolves public targets, blocks private/local network addresses, connects to the resolved public IP, and follows redirects manually with validation at each hop.
4. The scanner inspects TLS, redirects, headers, forms, password inputs, credential fields, external form actions, scripts, iframes, links, brand mentions, and page metadata.
5. A domain intelligence layer checks DNS posture, RDAP age, email-authentication hints, and typo-squatting similarity.
6. If `backend/models/phishing_url_model.joblib` exists, the backend uses that model's phishing probability. Otherwise it uses a labelled fallback heuristic.
7. Signals are converted into category scores, ranked evidence, a 0-100 trust score, risk score, verdict, and explanation.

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

## Deploy to Vercel

The repository is configured for Vercel as a single hosted web app:

- `frontend/` builds the React app.
- `api/index.py` exposes the FastAPI backend as a Vercel Python function.
- `vercel.json` routes `/api/*` to the backend and all other paths to the frontend.
- The frontend calls `/api/analyze` on the same origin, so no production API environment variable is required.

Recommended Vercel project settings:

- Project name: `linkscope-phishing-checker`
- Root directory: repository root
- Build command: `cd frontend && npm run build`
- Install command: `cd frontend && npm install`
- Output directory: `frontend/dist`

For CLI deployment from this local Windows folder, use a lowercase Vercel project name such as `linkscope-phishing-checker`. The local folder name is not used by GitHub-based Vercel imports when the project name is set in the Vercel dashboard.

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
  "trust_score": 28,
  "risk_score": 72,
  "confidence": "Medium",
  "probability": 0.72,
  "features": {},
  "inspection": {},
  "reasons": ["The URL does not use HTTPS."],
  "warnings": ["The page contains password input fields."],
  "positives": [],
  "model_source": "fallback heuristic",
  "summary": "This link shows multiple phishing-risk signals."
}
```

## Limitations

- LinkScope is a decision-support tool, not a guarantee that a site is safe or malicious.
- The scanner blocks private and local network targets to prevent internal network abuse.
- The scanner uses bounded, read-only HTTP inspection and never submits forms.
- It does not exploit systems, bypass protections, submit forms, or log into websites.
- It does not use paid reputation feeds unless one is added later.
- The model should be evaluated on current phishing datasets before operational deployment.

## Future Improvements

- Reputation feed integrations
- Screenshot analysis
- Email content analysis
- Browser extension
- Team dashboard and reporting
- Continuous model evaluation

## Positioning

LinkScope provides explainable link risk analysis for teams, employees, and individuals who need a fast second opinion before trusting a URL.

## Project Summary

Full-stack phishing detection website using a Python FastAPI backend, URL feature extraction, safe live website inspection, and a React TypeScript one-page interface for explainable trust scoring.
