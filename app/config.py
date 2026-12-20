import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-in-production")

    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_NAME = os.getenv("DB_NAME", "backlink_mitigation")
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")

    MAX_CRAWL_DEPTH = int(os.getenv("MAX_CRAWL_DEPTH", "3"))
    REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "15"))
    MODEL_PATH = str(BASE_DIR / os.getenv("MODEL_PATH", "models/xgb_classifier_model.json"))
    BACKUP_DIR = str(BASE_DIR / os.getenv("BACKUP_DIR", "backups"))
    USER_AGENT = os.getenv("USER_AGENT", "PNUP-BacklinkGuard/1.0")