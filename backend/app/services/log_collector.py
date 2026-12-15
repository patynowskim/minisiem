"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import base64
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timedelta, timezone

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

    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {
        "FAILED_LOGIN": re.compile(
            r"Failed\s+(?:password|none)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+([0-9a-fA-F.:]+)"
        ),
        "INVALID_USER": re.compile(
            r"Invalid\s+user\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)"
        ),
        "SUDO_USAGE": re.compile(
            r"^\s*(\S+)\s*:.*?(?:COMMAND=|authentication failure|incorrect password)"
        ),
    }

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
        Zwraca zapytanie PowerShell pobierające zdarzenia `Event ID 4625` z dziennika `Security`
        niezależnie od wersji językowej Windows i serializujące wynik do JSON.
        """
        if last_fetch is not None:
            since_iso = last_fetch.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            filter_hash = f"@{{ LogName='Security'; Id=4625; StartTime=[datetime]::Parse('{since_iso}').ToUniversalTime() }}"
            max_part = ""
        else:
            filter_hash = "@{ LogName='Security'; Id=4625 }"
            max_part = f" -MaxEvents {int(max_initial)}"

        return (
            f"try {{ $events = Get-WinEvent -FilterHashtable {filter_hash}{max_part} -ErrorAction Stop }} "
            "catch { $events = @() }; "
            "$out = foreach ($ev in $events) { "
            "$xml = [xml]$ev.ToXml(); "
            "$data = @{}; "
            "foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }; "
            "[PSCustomObject]@{ "
            "timestamp = $ev.TimeCreated.ToUniversalTime().ToString('o'); "
            "target_user = if ($data['TargetUserName']) { $data['TargetUserName'] } else { 'unknown' }; "
            "source_ip = if ($data['IpAddress']) { $data['IpAddress'] } else { '-' }; "
            "raw_log = $ev.Message "
            "} }; "
            "@($out) | ConvertTo-Json -Compress"
        )

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        Zwraca listę argumentów wywołania `journalctl` dla usług SSH/sudo w formacie JSON Lines
        z filtrem czasu od `last_fetch` (UTC).
        """
        args: list[str] = ["sudo", "-n"] if use_sudo else []
        args.extend(["journalctl", "--no-pager", "-o", "json", "-t", "sshd", "-t", "sudo"])
        if last_fetch is not None:
            since_str = last_fetch.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            args.extend(["--since", since_str])
        else:
            args.extend(["--since", "24 hours ago"])
        return args

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        Zwraca listę argumentów wywołania systemowego narzędzia `log show` na macOS
        dla usług uwierzytelniania (sshd / sudo) z filtrem czasu od `last_fetch`.
        """
        args = [
            "log",
            "show",
            "--style",
            "json",
            "--predicate",
            'process == "sshd" OR process == "sudo"',
        ]
        if last_fetch is not None:
            start_str = last_fetch.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S+0000")
            args.extend(["--start", start_str])
        else:
            args.extend(["--last", "24h"])
        return args

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def _ensure_utc(ts: datetime) -> datetime:
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        Rozpoznaje incydent uwierzytelnienia SSH / sudo na podstawie `LINUX_PATTERNS`
        i zwraca znormalizowany słownik 6 pól lub `None`.
        """
        if not message:
            return None

        ts_utc = LogCollector._ensure_utc(timestamp)
        raw_text = raw_entry if raw_entry is not None else message

        for alert_type in ("FAILED_LOGIN", "INVALID_USER", "SUDO_USAGE"):
            pattern = LogCollector.LINUX_PATTERNS.get(alert_type)
            if not pattern:
                continue
            match = pattern.search(message)
            if not match:
                continue

            if alert_type == "SUDO_USAGE":
                target_user = match.group(1)
                source_ip = "LOCAL_CONSOLE"
                summary = f"Użycie/próba autoryzacji sudo przez użytkownika {target_user}"
            elif alert_type == "INVALID_USER":
                target_user = match.group(1)
                source_ip = match.group(2)
                summary = f"Próba logowania SSH na nieistniejące konto {target_user} z IP {source_ip}"
            else:
                target_user = match.group(1)
                source_ip = match.group(2)
                summary = f"Nieudane logowanie SSH na konto {target_user} z IP {source_ip}"

            return {
                "timestamp": ts_utc,
                "source_ip": source_ip,
                "alert_type": alert_type,
                "target_user": target_user[:100],
                "message": summary[:500],
                "raw_log": raw_text,
            }

        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 pól z kodem `WIN_FAILED_LOGIN`.
        """
        if not stdout or not stdout.strip():
            return []
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            return []

        if isinstance(parsed, dict):
            items = [parsed]
        elif isinstance(parsed, list):
            items = parsed
        else:
            return []

        records: list[dict] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_ts = str(item.get("timestamp") or "").strip()
            try:
                ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            except ValueError:
                ts = datetime.now(timezone.utc)
            ts_utc = LogCollector._ensure_utc(ts)

            raw_ip = str(item.get("source_ip") or "").strip()
            source_ip = "LOCAL_CONSOLE" if raw_ip in ("", "-") else raw_ip
            target_user = str(item.get("target_user") or "unknown").strip() or "unknown"
            raw_log = str(item.get("raw_log") or json.dumps(item, ensure_ascii=False))
            summary = f"Nieudane logowanie Windows (4625) na konto {target_user} z IP {source_ip}"

            records.append(
                {
                    "timestamp": ts_utc,
                    "source_ip": source_ip,
                    "alert_type": "WIN_FAILED_LOGIN",
                    "target_user": target_user[:100],
                    "message": summary[:500],
                    "raw_log": raw_log,
                }
            )
        return records

    @staticmethod
    def _parse_journalctl_jsonl(stdout: str) -> list[dict]:
        records: list[dict] = []
        if not stdout:
            return records
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            msg = str(entry.get("MESSAGE") or "")
            usec_raw = entry.get("__REALTIME_TIMESTAMP")
            if usec_raw is not None:
                try:
                    ts = datetime.fromtimestamp(int(usec_raw) / 1_000_000, tz=timezone.utc)
                except (ValueError, OSError):
                    ts = datetime.now(timezone.utc)
            else:
                ts = datetime.now(timezone.utc)
            parsed = LogCollector.parse_ssh_message(msg, ts, raw_entry=msg)
            if parsed is not None:
                records.append(parsed)
        return records

    @staticmethod
    def _parse_macos_json(stdout: str) -> list[dict]:
        records: list[dict] = []
        if not stdout:
            return records
        try:
            entries = json.loads(stdout)
        except json.JSONDecodeError:
            return records
        if not isinstance(entries, list):
            return records
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            msg = str(entry.get("eventMessage") or "")
            raw_ts = str(entry.get("timestamp") or "").strip()
            try:
                ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            except ValueError:
                ts = datetime.now(timezone.utc)
            parsed = LogCollector.parse_ssh_message(msg, ts, raw_entry=msg)
            if parsed is not None:
                records.append(parsed)
        return records

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch`.
        """
        os_type = host.os_type.upper()
        mode = host.connection_mode.upper()

        if mode == "LOCAL":
            if os_type == "WINDOWS":
                ps_script = LogCollector.build_windows_4625_ps_query(last_fetch=last_fetch)
                stdout, _ = LogCollector.run_local_powershell(ps_script, timeout=20)
                records = LogCollector.parse_windows_json_output(stdout)
            elif os_type == "LINUX":
                args = LogCollector.build_linux_journalctl_args(last_fetch=last_fetch, use_sudo=False)
                stdout, _ = LogCollector.run_local_command(args, timeout=20)
                records = LogCollector._parse_journalctl_jsonl(stdout)
            elif os_type == "MACOS":
                args = LogCollector.build_macos_log_args(last_fetch=last_fetch)
                stdout, _ = LogCollector.run_local_command(args, timeout=20)
                records = LogCollector._parse_macos_json(stdout)
            else:
                records = []
        elif mode == "SSH":
            def _run_with_client(client: RemoteClient) -> list[dict]:
                if not client.is_connected:
                    raise ConnectionError(client.last_error or "Brak aktywnego połączenia SSH.")
                if os_type == "WINDOWS":
                    ps_script = LogCollector.build_windows_4625_ps_query(last_fetch=last_fetch)
                    out, err = client.run_ps(ps_script)
                    if out is None:
                        raise RuntimeError(err or "Błąd odczytu logów Windows przez SSH.")
                    return LogCollector.parse_windows_json_output(out)
                if os_type == "LINUX":
                    args = LogCollector.build_linux_journalctl_args(last_fetch=last_fetch, use_sudo=False)
                    out, err = client.run(shlex.join(args))
                    if out is None:
                        raise RuntimeError(err or "Błąd odczytu logów Linux przez SSH.")
                    return LogCollector._parse_journalctl_jsonl(out)
                if os_type == "MACOS":
                    args = LogCollector.build_macos_log_args(last_fetch=last_fetch)
                    out, err = client.run(shlex.join(args))
                    if out is None:
                        raise RuntimeError(err or "Błąd odczytu logów macOS przez SSH.")
                    return LogCollector._parse_macos_json(out)
                return []

            if ssh_client is not None:
                records = _run_with_client(ssh_client)
            else:
                with RemoteClient(
                    host=host.ip_address,
                    user=host.ssh_user or SSH_DEFAULT_USER,
                    port=host.ssh_port,
                    password=SSH_PASSWORD,
                    key_file=SSH_KEY_FILE,
                    timeout=SSH_TIMEOUT,
                ) as client:
                    records = _run_with_client(client)
        else:
            raise RuntimeError(f"Nieobsługiwany tryb połączenia: {host.connection_mode}")

        if last_fetch is not None:
            cutoff = LogCollector._ensure_utc(last_fetch) + timedelta(microseconds=1)
            records = [r for r in records if LogCollector._ensure_utc(r["timestamp"]) >= cutoff]

        return records
