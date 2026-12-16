"""
Serwis archiwizacji dowodowej Apache Parquet oraz wielowarstwowej korelacji SOC w `pandas` (`LogAnalyzer`).

Szczegółowe wymagania bezpieczeństwa i reguły detekcji incydentów znajdują się w dokumencie
`miniSIEM_specyfikacja.md` (Sekcja 3.3, Etap 3 oraz Etap 4).
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR
from app.models.siem import Alert, IPRegistry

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
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list[Alert]:
        """
        Analizuje zapisany plik `.parquet` zgodnie z regułami Etapu 4:
        - filtracja `IGNORED_LOCAL_SOURCES` i korelacja reputacji IP z `IPRegistry`,
        - detekcja `BRUTE_FORCE` w ruchomym oknie czasowym (`BRUTE_FORCE_WINDOW_MINUTES`, `BRUTE_FORCE_THRESHOLD`),
        - ochrona kont uprzywilejowanych (`PRIVILEGED_USERS`, `PRIVILEGED_ATTEMPT_THRESHOLD`),
        - korelacja międzyhostowa (`CROSS_HOST_WINDOW_MINUTES`) z automatyczną blokadą IP (`BANNED`).
        """
        df = LogAnalyzer.load_logs_from_parquet(filename)
        if df.empty:
            return []

        df = df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df = df.sort_values("timestamp").reset_index(drop=True)
        df["source_ip"] = df["source_ip"].astype(str).str.strip()
        df = df[~df["source_ip"].isin(IGNORED_LOCAL_SOURCES)].copy()
        if df.empty:
            return []

        df = df.reset_index(drop=True)
        window_str = f"{BRUTE_FORCE_WINDOW_MINUTES}min"
        df["attempt"] = 1
        df["ip_window_count"] = (
            df.groupby("source_ip")
            .rolling(window_str, on="timestamp")["attempt"]
            .sum()
            .reset_index(level=0, drop=True)
            .sort_index()
        )

        df["target_user_lower"] = df["target_user"].astype(str).str.strip().str.lower()
        df["is_privileged"] = df["target_user_lower"].isin(PRIVILEGED_USERS)
        df["priv_attempt"] = df["is_privileged"].astype(int)
        df["priv_window_count"] = (
            df.groupby("source_ip")
            .rolling(window_str, on="timestamp")["priv_attempt"]
            .sum()
            .reset_index(level=0, drop=True)
            .sort_index()
        )

        now_utc = datetime.now(timezone.utc)
        cross_cutoff = now_utc - timedelta(minutes=CROSS_HOST_WINDOW_MINUTES)
        ioc_map: dict[str, IPRegistry] = {}
        cross_host_ips: set[str] = set()

        for ip in df["source_ip"].unique():
            ioc = db.scalars(select(IPRegistry).where(IPRegistry.ip_address == ip)).first()
            if ioc is None:
                ioc = IPRegistry(ip_address=ip, status="UNKNOWN", last_seen=now_utc)
                db.add(ioc)
                db.flush()
            else:
                ioc.last_seen = now_utc

            if ioc.status != "TRUSTED":
                other_host_alert = db.scalars(
                    select(Alert).where(
                        Alert.source_ip == ip,
                        Alert.host_id != host_id,
                        Alert.timestamp >= cross_cutoff,
                    )
                ).first()
                if other_host_alert is not None:
                    ioc.status = "BANNED"
                    cross_host_ips.add(ip)

            ioc_map[ip] = ioc

        alerts: list[Alert] = []
        emitted_cross_host: set[str] = set()

        for _, row in df.iterrows():
            ip = str(row["source_ip"])
            ioc = ioc_map[ip]
            if ioc.status == "TRUSTED":
                continue

            alert_type = str(row["alert_type"])
            severity = "CRITICAL" if ioc.status == "BANNED" else "WARNING"
            message = str(row["message"])
            ip_count = int(row["ip_window_count"])
            priv_count = int(row["priv_window_count"])

            if ip in cross_host_ips and ip not in emitted_cross_host:
                alert_type = "CROSS_HOST_ATTACK"
                severity = "CRITICAL"
                message = (
                    f"Korelacja międzyhostowa (Cross-Host): wykryto ataki z IP {ip} "
                    f"na wielu maszynach w oknie {CROSS_HOST_WINDOW_MINUTES} min (status: BANNED)"
                )
                emitted_cross_host.add(ip)
            elif bool(row["is_privileged"]):
                alert_type = "PRIVILEGED_ACCOUNT_ATTACK"
                if priv_count >= PRIVILEGED_ATTEMPT_THRESHOLD or ioc.status == "BANNED":
                    severity = "CRITICAL"
                    message = (
                        f"Atak na konto uprzywilejowane ({row['target_user']}): "
                        f"{priv_count} prób w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z IP {ip}"
                    )
            elif ip_count >= BRUTE_FORCE_THRESHOLD:
                alert_type = "BRUTE_FORCE"
                severity = "CRITICAL"
                message = (
                    f"Wykryto atak Brute-Force: {ip_count} nieudanych prób logowania "
                    f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z IP {ip}"
                )

            alerts.append(
                Alert(
                    host_id=host_id,
                    timestamp=row["timestamp"].to_pydatetime(),
                    alert_type=alert_type,
                    source_ip=ip,
                    target_user=str(row["target_user"])[:100],
                    severity=severity,
                    message=message[:500],
                    raw_log=str(row["raw_log"]),
                )
            )

        return alerts
