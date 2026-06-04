# Model Card

## Intended Use

This project demonstrates phishing risk analysis for a bachelor thesis defence, GitHub portfolio, resume, and LinkedIn profile. It is educational and demonstrative, not a replacement for professional security systems.

## Thesis Model

Input 50 features -> Dense 32 ReLU -> Dropout 0.2 -> Dense 16 ReLU -> Dropout 0.2 -> Sigmoid output.

## Web App Model

URL-only feature extractor -> trained classifier -> phishing probability -> risk score.

The backend loads `backend/models/phishing_url_model.joblib` when available. If the model file is missing, it runs in a clearly labelled fallback heuristic mode.

## Inputs

Only the pasted URL string is used. The app does not scrape, visit URLs, call external APIs, or perform security scanning.

## Limitations

- URL-only analysis can miss threats that require webpage content, hosting reputation, screenshots, redirects, or behavior analysis.
- The model should be evaluated on newer datasets before operational use.
- Risk explanations are based on extracted URL patterns and should be interpreted as signals, not proof.

