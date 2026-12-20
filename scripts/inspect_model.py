import json
from pathlib import Path

MODEL_PATH = Path("models/xgb_classifier_model.json")


def inspect_raw_json(path: Path) -> None:
    print(f"Membaca metadata JSON mentah: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    learner = data.get("learner", {})
    model_param = learner.get("learner_model_param", {})

    print("XGBoost version     :", data.get("version"))
    print("Objective           :", learner.get("objective", {}).get("name"))
    print("num_feature         :", model_param.get("num_feature"))
    print("num_class           :", model_param.get("num_class"))
    print("base_score          :", model_param.get("base_score"))

    feature_names = learner.get("feature_names", [])
    feature_types = learner.get("feature_types", [])
    print(f"feature_names ({len(feature_names)}):")
    for idx, name in enumerate(feature_names):
        ftype = feature_types[idx] if idx < len(feature_types) else "unknown"
        print(f"  {idx:02d}. {name} ({ftype})")


def inspect_with_xgboost(path: Path) -> None:
    try:
        import xgboost as xgb
    except ImportError:
        print("\n[INFO] Library xgboost belum terpasang; melewati load Booster.")
        return

    print(f"\nLoad model dengan xgboost {xgb.__version__}...")
    booster = xgb.Booster()
    booster.load_model(str(path))
    print("num_features()      :", booster.num_features())
    print("num_boosted_rounds():", booster.num_boosted_rounds())
    print("feature_names       :", booster.feature_names)
    print("feature_types       :", booster.feature_types)


if __name__ == "__main__":
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"File tidak ditemukan: {MODEL_PATH}. "
            "Salin xgb_classifier_model.json dari folder sentineye/models/ terlebih dahulu."
        )
    inspect_raw_json(MODEL_PATH)
    inspect_with_xgboost(MODEL_PATH)