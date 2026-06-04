from __future__ import annotations

from pathlib import Path
from typing import Tuple

import pandas as pd


URL_COLUMNS = ["url", "URL"]
LABEL_COLUMNS = ["label", "Label", "status"]


def load_dataset(path: Path) -> Tuple[pd.Series, pd.Series]:
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {path}. Place a CSV file there or pass --dataset C:\\path\\to\\dataset.csv."
        )

    data = pd.read_csv(path)
    url_column = next((column for column in URL_COLUMNS if column in data.columns), None)
    label_column = next((column for column in LABEL_COLUMNS if column in data.columns), None)

    if url_column is None or label_column is None:
        raise ValueError("Dataset must contain one URL column (url or URL) and one label column (label, Label, or status).")

    urls = data[url_column].astype(str)
    labels = data[label_column].map(_normalize_label)
    valid = labels.notna()
    return urls[valid], labels[valid].astype(int)


def _normalize_label(value: object) -> int | None:
    text = str(value).strip().lower()
    if text in {"1", "phishing", "malicious", "bad", "true"}:
        return 1
    if text in {"0", "legitimate", "benign", "good", "false"}:
        return 0
    return None

