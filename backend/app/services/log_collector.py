"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import base64
import json
import os
import re
import subprocess
from datetime import datetime, timezone

import psutil

from app.core.config import (  # noqa: F401
    SSH_DEFAULT_USER,
    SSH_KEY_FILE,
    SSH_PASSWORD,
    SSH_TIMEOUT,
    TELEMETRY_WARN_CPU,
    TELEMETRY_WARN_DISK,
    TELEMETRY_WARN_RAM,
)
from app.models.siem import Host
from app.services.remote_client import RemoteClient


class LogCollector:
    """Obsługuje bezpieczne komendy lokalne, odczyt telemetrii (LOCAL/SSH) oraz pobieranie i normalizację logów."""

    # TODO (Etap 3): Zdefiniuj skompilowane wyrażenia regularne dla komunikatów SSH oraz sudo
    # zgodnie z wymaganiami w `miniSIEM_specyfikacja.md` (Sekcja 3.3 i Etap 3).
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {}

    # =========================================================================
    # ETAP 2: BEZPIECZNE URUCHAMIANIE PROCESÓW LOKALNYCH I TELEMETRIA (LOCAL/SSH)
    # =========================================================================

    @staticmethod
    def _format_uptime(total_seconds: float) -> str:
        """Formatuje czas pracy systemu w sekundach do postaci czytelnej dla operatora."""
        seconds = max(0, int(total_seconds))
        days, rem = divmod(seconds, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, _ = divmod(rem, 60)
        if days > 0:
            return f"{days}d {hours}h {minutes}m"
        return f"{hours}h {minutes}m"

    @staticmethod
    def run_local_command(args: list[str], timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia proces lokalny bez udziału powłoki systemowej (`shell=False`) z limitem `timeout`.
        Zwraca krotkę `(stdout, stderr)` z oczyszczonymi białymi znakami na końcach.
        """
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                shell=False,
            )
            return proc.stdout.strip(), proc.stderr.strip()
        except subprocess.TimeoutExpired:
            return "", f"Przekroczono limit czasu ({timeout}s) wykonania polecenia."
        except (OSError, ValueError) as exc:
            return "", str(exc)

    @staticmethod
    def run_local_powershell(ps_script: str, timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia skrypt PowerShell na lokalnym hoście Windows w trybie nieinteraktywnym
        z wymuszonym kodowaniem wyjścia UTF-8.
        """
        full_script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"{ps_script}"
        )
        encoded = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
        return LogCollector.run_local_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            timeout=timeout,
        )

    @staticmethod
    def _collect_remote_telemetry(host: Host) -> tuple[float, float, float, str]:
        """Pobiera CPU, RAM, dysk (%) oraz uptime ze zdalnej maszyny przez RemoteClient."""
        with RemoteClient(
            host=host.ip_address,
            user=host.ssh_user or SSH_DEFAULT_USER,
            port=host.ssh_port,
            password=SSH_PASSWORD,
            key_file=SSH_KEY_FILE,
            timeout=SSH_TIMEOUT,
        ) as ssh:
            if not ssh.is_connected:
                raise ConnectionError(ssh.last_error or "Nie udało się nawiązać połączenia SSH.")

            if host.os_type == "WINDOWS":
                ps_script = (
                    "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
                    "$os = Get-CimInstance Win32_OperatingSystem; "
                    "$ram = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1); "
                    "$diskObj = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\"; "
                    "$disk = if ($diskObj -and $diskObj.Size -gt 0) { [math]::Round((($diskObj.Size - $diskObj.FreeSpace) / $diskObj.Size) * 100, 1) } else { 0 }; "
                    "$up = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds; "
                    "@{ cpu=[double]$cpu; ram=[double]$ram; disk=[double]$disk; uptime=$up } | ConvertTo-Json -Compress"
                )
                stdout, stderr = ssh.run_ps(ps_script)
                if stdout is None:
                    raise RuntimeError(stderr or "Błąd odczytu telemetrii Windows przez SSH.")
                try:
                    data = json.loads(stdout)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"Niepoprawna odpowiedź telemetrii Windows: {exc}") from exc
                return (
                    round(float(data.get("cpu", 0.0)), 1),
                    round(float(data.get("ram", 0.0)), 1),
                    round(float(data.get("disk", 0.0)), 1),
                    LogCollector._format_uptime(float(data.get("uptime", 0.0))),
                )

            # LINUX / MACOS
            cmd = (
                "sh -c '"
                "CPU=$(top -bn1 2>/dev/null | awk -F\"[, ]+\" \"/Cpu\\(s\\)|CPU usage/{for(i=1;i<=NF;i++) if(\\$i==\\\"id,\\\" || \\$i==\\\"idle\\\"){print 100-\\$(i-1); exit}}\"); "
                "[ -z \"$CPU\" ] && CPU=0; "
                "RAM=$(free 2>/dev/null | awk \"/Mem:/{printf \\\"%.1f\\\", \\$3/\\$2*100}\"); "
                "[ -z \"$RAM\" ] && RAM=0; "
                "DISK=$(df -P / | awk \"NR==2{gsub(/%/,\\\"\\\",\\$5); print \\$5}\"); "
                "UP=$(awk \"{print int(\\$1)}\" /proc/uptime 2>/dev/null || echo 0); "
                "echo \"$CPU|$RAM|$DISK|$UP\"'"
            )
            stdout, stderr = ssh.run(cmd)
            if stdout is None:
                raise RuntimeError(stderr or "Błąd odczytu telemetrii przez SSH.")
            parts = stdout.strip().splitlines()[-1].split("|")
            if len(parts) != 4:
                raise RuntimeError(f"Nieoczekiwany format telemetrii SSH: {stdout}")
            return (
                round(float(parts[0]), 1),
                round(float(parts[1]), 1),
                round(float(parts[2]), 1),
                LogCollector._format_uptime(float(parts[3])),
            )

    @staticmethod
    def collect_host_telemetry(host: Host) -> dict:
        """
        Pobiera metryki zasobów maszyny `host` kanałem `LOCAL` lub `SSH`, wyznacza status
        względem progów `TELEMETRY_WARN_*` i zwraca słownik zgodny z `TelemetryResponse`.
        """
        checked_at = datetime.now(timezone.utc)
        if not host.is_active:
            return {
                "host_id": host.id,
                "hostname": host.hostname,
                "os_type": host.os_type,
                "connection_mode": host.connection_mode,
                "cpu_percent": 0.0,
                "ram_percent": 0.0,
                "disk_percent": 0.0,
                "uptime": "offline",
                "status": "OFFLINE",
                "checked_at": checked_at,
            }

        if host.connection_mode == "LOCAL":
            cpu_percent = round(float(psutil.cpu_percent(interval=0.2)), 1)
            ram_percent = round(float(psutil.virtual_memory().percent), 1)
            disk_root = "C:\\" if os.name == "nt" else "/"
            disk_percent = round(float(psutil.disk_usage(disk_root).percent), 1)
            uptime_seconds = datetime.now(timezone.utc).timestamp() - psutil.boot_time()
            uptime = LogCollector._format_uptime(uptime_seconds)
        elif host.connection_mode == "SSH":
            cpu_percent, ram_percent, disk_percent, uptime = LogCollector._collect_remote_telemetry(host)
        else:
            raise RuntimeError(f"Nieobsługiwany tryb połączenia: {host.connection_mode}")

        is_warning = (
            cpu_percent >= TELEMETRY_WARN_CPU
            or ram_percent >= TELEMETRY_WARN_RAM
            or disk_percent >= TELEMETRY_WARN_DISK
        )
        return {
            "host_id": host.id,
            "hostname": host.hostname,
            "os_type": host.os_type,
            "connection_mode": host.connection_mode,
            "cpu_percent": cpu_percent,
            "ram_percent": ram_percent,
            "disk_percent": disk_percent,
            "uptime": uptime,
            "status": "WARNING" if is_warning else "OK",
            "checked_at": checked_at,
        }

    # =========================================================================
    # ETAP 3: BUDOWANIE ZAPYTAŃ DO DZIENNIKÓW SYSTEMOWYCH
    # =========================================================================

    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        TODO (Etap 3):
        Zwraca zapytanie PowerShell pobierające zdarzenia `Event ID 4625` z dziennika `Security`
        (niezależnie od wersji językowej Windows) i serializujące wynik do JSON zgodnie
        z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.3).
        """
        _ = (last_fetch, max_initial)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_windows_4625_ps_query.")

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        TODO (Etap 3):
        Zwraca listę argumentów wywołania `journalctl` dla usług SSH w formacie JSON Lines
        z filtrem czasu od `last_fetch` (UTC) zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = (last_fetch, use_sudo)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_linux_journalctl_args.")

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        TODO (Etap 3 — wymagane w przypadku monitorowania maszyny MACOS):
        Zwraca listę argumentów wywołania systemowego narzędzia dziennika zdarzeń macOS
        dla usług uwierzytelniania (SSH / sudo) z filtrem czasu od `last_fetch`
        zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = last_fetch
        return []

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        TODO (Etap 3):
        Rozpoznaje incydent uwierzytelnienia SSH / sudo na podstawie `LINUX_PATTERNS`
        i zwraca znormalizowany słownik 6 pól (Sekcja 3.3 specyfikacji) lub `None`.
        """
        _ = (message, timestamp, raw_entry)
        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        TODO (Etap 3):
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 pól zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        if not stdout or not stdout.strip():
            return []
        _ = json
        return []

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        TODO (Etap 3):
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch` i zwraca
        znormalizowaną listę słowników zgodną z Sekcją 3.3 specyfikacji.
        Wskazówka: przy wywołaniu zdalnym `RemoteClient.run(...)` łącz listę argumentów
        za pomocą `shlex.join(args)`, aby bezpiecznie zachować argumenty ze spacjami.
        """
        _ = (host, last_fetch, ssh_client)
        return []
