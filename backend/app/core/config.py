"""
Konfiguracja aplikacji miniSIEM (app/core/config.py).

Bezpieczeństwo (OWASP A02:2025):
- Zmienne środowiskowe są wczytywane z lokalnego pliku `.env` (wykluczonego w `.gitignore`).
- Poświadczenia SSH (klucz prywatny lub hasło) nigdy nie są zapisywane w bazie SQLite
  ani w kodzie źródłowym.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# Katalog główny backendu (backend/)
BACKEND_DIR: Path = Path(__file__).resolve().parents[2]

# Wczytanie zmiennych z backend/.env (jeśli plik istnieje)
load_dotenv(BACKEND_DIR / ".env")

# Katalog archiwum plików Apache Parquet (poza katalogiem frontendu)
STORAGE_DIR: Path = (BACKEND_DIR / "storage").resolve()
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

# Parametry JWT
SECRET_KEY: str = os.getenv(
    "SECRET_KEY",
    "dev-only-minisiem-jwt-key-change-in-dotenv-min-32-bytes",
)
ALGORITHM: str = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

# Baza danych SQLite
DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./siem.db")

# Parametry połączeń zdalnych SSH (paramiko)
SSH_DEFAULT_USER: str = os.getenv("SSH_DEFAULT_USER", "vagrant")
SSH_KEY_FILE: str | None = os.getenv("SSH_KEY_FILE") or None
SSH_PASSWORD: str | None = os.getenv("SSH_PASSWORD") or None
SSH_TIMEOUT: int = int(os.getenv("SSH_TIMEOUT", "10"))

# Progi ostrzegawcze dla telemetrii hostów (%)
TELEMETRY_WARN_CPU: float = float(os.getenv("TELEMETRY_WARN_CPU", "85.0"))
TELEMETRY_WARN_RAM: float = float(os.getenv("TELEMETRY_WARN_RAM", "85.0"))
TELEMETRY_WARN_DISK: float = float(os.getenv("TELEMETRY_WARN_DISK", "90.0"))

# Dozwolone źródła CORS dla środowiska laboratoryjnego
CORS_ORIGINS: list[str] = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:5501",
    "http://127.0.0.1:5501",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
