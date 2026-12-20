from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd
import xgboost as xgb

from app.services.feature_extractor import FEATURE_NAMES


class XGBSpamDetector:
    def __init__(
        self,
        model_path: str,
        threshold: float = 0.5,
        high_threshold: float = 0.8,
    ) -> None:
        self.model_path = Path(model_path)
        self.threshold = threshold
        self.high_threshold = high_threshold
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model XGBoost tidak ditemukan: {self.model_path}")

        self.booster = xgb.Booster()
        self.booster.load_model(str(self.model_path))

        model_features = list(self.booster.feature_names or [])
        if model_features and model_features != FEATURE_NAMES:
            raise ValueError(
                f"Feature mismatch! Model mengharapkan {model_features}, "
                f"tetapi extractor mengirim {FEATURE_NAMES}."
            )
        self.model_version = f"xgb-{xgb.__version__}-{self.model_path.name}"

    def predict_batch(self, feature_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not feature_rows:
            return []

        df = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
        df["url_entropy"] = df["url_entropy"].astype("float64")
        df["anchor_entropy"] = df["anchor_entropy"].astype("float64")
        for col in ("is_external", "is_hidden", "is_offscreen", "is_tiny", "has_keyword"):
            df[col] = df[col].astype("int64")

        dmatrix = xgb.DMatrix(df, feature_names=FEATURE_NAMES)
        probs = self.booster.predict(dmatrix)

        predictions: list[dict[str, Any]] = []
        for prob in probs:
            prob_spam = float(prob)
            is_flagged = prob_spam > self.threshold
            if prob_spam > self.high_threshold:
                status = "Spam"
            elif prob_spam > self.threshold:
                status = "Mencurigakan"
            else:
                status = "Aman"

            predictions.append(
                {
                    "label": "spam" if is_flagged else "normal",
                    "status": status,
                    "probability_spam": round(prob_spam, 6),
                    "confidence_score": round(prob_spam if is_flagged else (1.0 - prob_spam), 6),
                    "model_version": self.model_version,
                }
            )
        return predictions