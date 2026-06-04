# LinkScope Model Card

## Intended Use

LinkScope provides explainable phishing risk analysis for public URLs. It is designed as a professional trust-scoring service for screening links before users decide whether to open or trust them.

## URL Risk Model

The service extracts URL features such as length, HTTPS usage, suspicious keywords, IP address usage, query parameters, special characters, entropy, suspicious TLDs, brand terms, encoded redirect targets, and typo-squatting style brand similarity.

## Live Inspection

URL feature extractor -> DNS/RDAP domain intelligence -> safe bounded website inspection -> trained classifier or fallback heuristic -> weighted scoring engine -> trust score.

The backend loads `backend/models/phishing_url_model.joblib` when available. If the model file is missing, it runs in a clearly labelled fallback heuristic mode.

## Scoring

The scoring engine groups evidence into URL, domain, network, transport, page, and model categories. It applies heavier penalties to high-confidence phishing patterns such as brand lookalike domains, external credential forms, invalid TLS, private-network targets, encoded redirect URLs, and brand mismatch on page content.

## Inputs

The scanner uses the pasted URL, extracted URL features, DNS records, RDAP domain age when available, and safe HTTP/HTTPS page inspection. It follows redirects manually, blocks private/local network targets, reads only a capped response size, and does not exploit systems, bypass protections, submit forms, or log into websites.

## Limitations

- The scanner blocks private and local network targets.
- It can miss threats that require paid reputation feeds, dynamic browser rendering, screenshots, or authenticated analysis.
- The model should be evaluated on current phishing datasets before operational deployment.
- Risk explanations are based on extracted URL patterns and inspection signals, not proof.
