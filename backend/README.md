# Backend

FastAPI service for phishing trust scoring. The API combines URL feature extraction, a trained portable URL model, safe live website inspection, and domain intelligence. Production loads `backend/models/phishing_url_model.json`; if that file is missing, it can still load the legacy `backend/models/phishing_url_model.joblib`, then falls back to a clearly labelled heuristic.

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
python training/generate_seed_dataset.py
python training/train_model.py --dataset C:\path\to\urls.csv
```

The CSV must include `url` or `URL`, plus `label`, `Label`, or `status`. The default generated seed dataset is pattern-focused and reproducible; replace it with a larger real-world URL dataset for stronger production accuracy. Training writes both a local `phishing_url_model.joblib` and a portable `phishing_url_model.json`. The JSON model is what the hosted API uses so production does not need scikit-learn.

## Scoring

The score is not a simple database lookup. The model estimates URL risk from extracted URL features, then the scoring engine combines that with live inspection and domain intelligence. The default training generator enriches the seed set with public URLhaus malicious URLs, the Phishing.Database active list, and Tranco popular domains when those feeds are reachable.

- URL model probability from length, scheme, suspicious words, TLDs, entropy, brand impersonation, shorteners, punycode, encoded redirects, risky file extensions, email leakage in URLs, long domain labels, repeated path sections, unusual ports, and similar URL features.
- Live inspection for reachability, redirects, TLS, HTTP status, security headers, forms, password fields, external form submissions, scripts, iframes, and risky downloads.
- Domain intelligence for DNS, nameservers, MX, SPF, DMARC, RDAP age, and brand similarity.
- Positive offsets for strong trust signals like HTTPS, valid TLS, a reachable page, no password forms, DNS resolution, older registration, and DMARC.

## Inspection

The service checks public HTTP/HTTPS targets with tight timeouts and redirect limits. It blocks private and local network addresses, then inspects reachability, redirects, TLS, common security headers, forms, password fields, external form actions, scripts, links, and page metadata.
