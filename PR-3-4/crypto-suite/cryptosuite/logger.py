"""Базова система журналювання (JSON Lines).

Кожна подія (шифрування, дешифрування, підпис, перевірка, генерація/ротація ключа,
помилка) записується окремим JSON-рядком у logs/crypto.jsonl.
Секрети (ключі, паролі, відкритий текст) у журнал НІКОЛИ не потрапляють.
"""
import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

LOG_DIR = os.environ.get("CRYPTOSUITE_LOG_DIR", "logs")
LOG_FILE = os.path.join(LOG_DIR, "crypto.jsonl")

# Ключі, які заборонено писати в журнал навіть випадково
_FORBIDDEN = {"key", "password", "plaintext", "secret", "kek", "passphrase"}


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            for k, v in fields.items():
                if k.lower() in _FORBIDDEN:
                    v = "***"
                payload[k] = v
        return json.dumps(payload, ensure_ascii=False)


def get_logger(name: str = "cryptosuite") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    os.makedirs(LOG_DIR, exist_ok=True)
    fh = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    fh.setFormatter(JSONFormatter())
    logger.addHandler(fh)
    return logger


def log_event(event: str, status: str = "ok", level: int = logging.INFO, **fields) -> None:
    """Зручна обгортка: log_event('sym.encrypt', alg='AES-256-GCM', ms=1.2)."""
    fields["status"] = status
    get_logger().log(level, event, extra={"fields": fields})
