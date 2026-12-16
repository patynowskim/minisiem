"""
Serwis archiwizacji dowodowej Apache Parquet oraz wielowarstwowej korelacji SOC w `pandas` (`LogAnalyzer`).

Szczegółowe wymagania bezpieczeństwa i reguły detekcji incydentów znajdują się w dokumencie
`miniSIEM_specyfikacja.md` (Sekcja 3.3, Etap 3 oraz Etap 4).
"""
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR

EXPECTED_COLUMNS: list[str] = [
    "timestamp",
    "source_ip",
    "alert_type",
    "target_user",
    "message",
    "raw_log",
]

BRUTE_FORCE_THRESHOLD: int = 5
BRUTE_FORCE_WINDOW_MINUTES: int = 5
PRIVILEGED_USERS: set[str] = {"root", "admin", "administrator"}
PRIVILEGED_ATTEMPT_THRESHOLD: int = 3
CROSS_HOST_WINDOW_MINUTES: int = 30
IGNORED_LOCAL_SOURCES: set[str] = {"", "-", "LOCAL", "LOCAL_CONSOLE"}


class LogAnalyzer:
    """Zarządza archiwami Apache Parquet w `STORAGE_DIR` oraz korelacją incydentów w `pandas`."""

    @staticmethod
    def resolve_safe_storage_path(filename: str) -> Path:
        """
        Wyznacza kanoniczną ścieżkę pliku wewnątrz `STORAGE_DIR` i weryfikuje
        ochronę przed Path Traversal (OWASP A01:2025).
        """
        if not filename or not filename.strip():
            raise ValueError("Nazwa pliku archiwum nie może być pusta.")
        clean_name = filename.strip()
        if Path(clean_name).name != clean_name:
            raise ValueError(f"Niedozwolona ścieżka pliku archiwum: {filename}")
        base_dir = STORAGE_DIR.resolve()
        candidate = (base_dir / clean_name).resolve()
        if not candidate.is_relative_to(base_dir) or candidate == base_dir:
            raise ValueError(f"Próba wyjścia poza katalog STORAGE_DIR: {filename}")
        return candidate

    @staticmethod
    def save_logs_to_parquet(records: list[dict], host_id: int) -> tuple[str, int]:
        """
        Zapisuje niepustą listę znormalizowanych zdarzeń do skompresowanego pliku `.parquet`
        w `STORAGE_DIR` o schemacie `EXPECTED_COLUMNS`. Zwraca `(filename, record_count)`.
        """
        if not records:
            return "", 0

        df = pd.DataFrame(records)[EXPECTED_COLUMNS].copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        for col in ("source_ip", "alert_type", "target_user", "message", "raw_log"):
            df[col] = df[col].astype(str)

        ts_label = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        filename = f"logs_host{host_id}_{ts_label}.parquet"
        target_path = LogAnalyzer.resolve_safe_storage_path(filename)
        df.to_parquet(target_path, engine="pyarrow", compression="snappy", index=False)
        return filename, len(df)

    @staticmethod
    def load_logs_from_parquet(filename: str) -> pd.DataFrame:
        """
        Weryfikuje ścieżkę przez `resolve_safe_storage_path` i wczytuje plik `.parquet` do `pd.DataFrame`.
        """
        target_path = LogAnalyzer.resolve_safe_storage_path(filename)
        if not target_path.exists():
            raise FileNotFoundError(f"Brak pliku archiwum Parquet: {filename}")
        return pd.read_parquet(target_path, engine="pyarrow")

    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list:
        """
        TODO (Etap 4 — Wielowarstwowa korelacja SOC w `pandas`):
        Analizuje zapisany plik `.parquet` zgodnie z regułami Etapu 4 w `miniSIEM_specyfikacja.md`:
        - filtrowanie `IGNORED_LOCAL_SOURCES` i korelacja reputacji IP z `IPRegistry`,
        - detekcja `BRUTE_FORCE` w ruchomym oknie czasowym (`BRUTE_FORCE_WINDOW_MINUTES`, `BRUTE_FORCE_THRESHOLD`),
        - ochrona kont uprzywilejowanych (`PRIVILEGED_USERS`, `PRIVILEGED_ATTEMPT_THRESHOLD`),
        - korelacja międzyhostowa (`CROSS_HOST_WINDOW_MINUTES`) z automatyczną blokadą IP (`BANNED`).
        Zwraca listę obiektów ORM `Alert` gotowych do zapisu w bazie danych.
        """
        _ = (
            db,
            host_id,
            filename,
            BRUTE_FORCE_THRESHOLD,
            BRUTE_FORCE_WINDOW_MINUTES,
            PRIVILEGED_USERS,
            PRIVILEGED_ATTEMPT_THRESHOLD,
            CROSS_HOST_WINDOW_MINUTES,
            IGNORED_LOCAL_SOURCES,
        )
        return []
