"""
Klient połączeń zdalnych SSH/SFTP na bazie biblioteki paramiko (wzorzec z Wykładu 07).

Obsługuje protokół menedżera kontekstu (`with RemoteClient(...) as ssh:`),
gwarantując zamknięcie gniazd sieciowych po zakończeniu operacji.
"""
import base64
import paramiko


class RemoteClient:
    """Klient SSH/SFTP do zdalnego odczytu telemetrii oraz dzienników zdarzeń."""

    def __init__(
        self,
        host: str | None = None,
        user: str | None = None,
        port: int = 22,
        password: str | None = None,
        key_file: str | None = None,
        timeout: int = 10,
        config: object | None = None,
    ) -> None:
        if config is not None:
            self.hostname = getattr(config, "HOST", host)
            self.username = getattr(config, "USER", user)
            self.password = getattr(config, "PASSWORD", password)
            self.key_file = getattr(config, "KEY_FILE", key_file)
            self.port = getattr(config, "PORT", port)
            self.timeout = getattr(config, "TIMEOUT", timeout)
        else:
            self.hostname = host or ""
            self.username = user or ""
            self.password = password
            self.key_file = key_file
            self.port = port
            self.timeout = timeout

        self.client: paramiko.SSHClient | None = None
        self.last_error: str | None = None

    @property
    def is_connected(self) -> bool:
        return self.client is not None

    def __enter__(self) -> "RemoteClient":
        """Nawiązuje sesję SSH przy wejściu do bloku `with`."""
        try:
            ssh = paramiko.SSHClient()
            # Środowisko laboratoryjne (Vagrant / lokalne VM): AutoAddPolicy.
            # W środowisku produkcyjnym wymagane jest load_system_host_keys() + RejectPolicy().
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                password=self.password,
                key_filename=self.key_file,
                timeout=self.timeout,
                look_for_keys=bool(not self.password and not self.key_file),
                allow_agent=bool(not self.password and not self.key_file),
            )
            self.client = ssh
            self.last_error = None
        except paramiko.AuthenticationException:
            self.last_error = "Błąd uwierzytelniania SSH (sprawdź login, klucz prywatny lub hasło w pliku .env)."
            self.client = None
        except paramiko.SSHException as exc:
            self.last_error = f"Błąd protokołu SSH: {exc}"
            self.client = None
        except Exception as exc:
            self.last_error = f"Brak połączenia z hostem {self.hostname}:{self.port} ({exc})"
            self.client = None
        return self

    def run(self, command: str) -> tuple[str | None, str]:
        """Wykonuje komendę na zdalnej maszynie przez SSH i zwraca krotkę `(stdout, stderr)`."""
        if not self.client:
            return None, self.last_error or "Brak aktywnego połączenia SSH."
        try:
            _, stdout, stderr = self.client.exec_command(command, timeout=self.timeout)
            out_text = stdout.read().decode("utf-8", errors="replace").strip()
            err_text = stderr.read().decode("utf-8", errors="replace").strip()
            return out_text, err_text
        except Exception as exc:
            return None, f"Błąd wykonania zdalnej komendy: {exc}"

    def run_ps(self, ps_script: str) -> tuple[str | None, str]:
        """
        Uruchamia zapytanie PowerShell na zdalnym hoście Windows z OpenSSH Server.
        Użycie `-EncodedCommand` (UTF-16LE Base64) eliminuje błędy escapowania cudzysłowów
        oraz potoków niezależnie od domyślnej powłoki SSH (cmd.exe lub powershell.exe).
        """
        full_script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"{ps_script}"
        )
        encoded = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
        return self.run(f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}")

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        """Zamyka połączenie SSH przy wyjściu z bloku `with`."""
        if self.client:
            self.client.close()
            self.client = None
        return False
