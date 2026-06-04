# Model Card

## Intended Use

This project demonstrates phishing risk analysis for a bachelor thesis defence, GitHub portfolio, resume, and LinkedIn profile. It is educational and demonstrative, not a replacement for professional security systems.

## Thesis Model

Input 50 features -> Dense 32 ReLU -> Dropout 0.2 -> Dense 16 ReLU -> Dropout 0.2 -> Sigmoid output.

## Web App Model

URL feature extractor -> safe live website inspection -> trained classifier or fallback heuristic -> phishing probability -> trust score.

The backend loads `backend/models/phishing_url_model.joblib` when available. If the model file is missing, it runs in a clearly labelled fallback heuristic mode.

## Inputs

The scanner uses the pasted URL, extracted URL features, and safe HTTP/HTTPS page inspection. It does not exploit systems, bypass protections, submit forms, or log into websites.

## Limitations

- The scanner blocks private and local network targets.
- It can miss threats that require paid reputation feeds, dynamic browser rendering, screenshots, or authenticated analysis.
- The model should be evaluated on newer datasets before operational use.
- Risk explanations are based on extracted URL patterns and should be interpreted as signals, not proof.
