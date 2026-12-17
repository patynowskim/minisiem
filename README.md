# miniSIEM

System monitorowania zasobów maszyn, przyrostowego gromadzenia i archiwizacji dzienników zdarzeń w formacie Apache Parquet oraz wielowarstwowej korelacji incydentów bezpieczeństwa SOC.

## 1. Opis projektu i stos technologiczny

Główne funkcjonalności:
- **Telemetria maszyn (`LOCAL` / `SSH`):** odczyt obciążenia CPU, zajętości RAM, dysku systemowego oraz czasu pracy (*uptime*) z oceną progów ostrzegawczych (`OK` / `WARNING` / `OFFLINE`).
- **Przyrostowe pobieranie i archiwizacja logów:** odczyt zdarzeń uwierzytelniania z dzienników Windows (`Event ID 4625`), Linux (`journalctl` — `sshd` / `sudo`) oraz macOS (`log show`) od znacznika `last_fetch`, z zapisem dowodowym w skompresowanych plikach `.parquet` (`snappy`).
- **Silnik korelacji SOC (`pandas`):** automatyczna klasyfikacja reputacji adresów IP (`IPRegistry`) oraz detekcja ataków `BRUTE_FORCE`, `PRIVILEGED_ACCOUNT_ATTACK` i `CROSS_HOST_ATTACK`.
- **Panel operatora (SPA + RBAC):** podział ról `ADMIN` / `ANALYST`, wskaźniki KPI, filtrowanie alertów, bezpieczna inspekcja `raw_log` w oknie `<dialog>` oraz motyw jasny/ciemny (`localStorage`).

Stos technologiczny:
- **Backend:** Python 3.10+, FastAPI, Uvicorn, SQLAlchemy 2.0, SQLite, Pydantic v2, `bcrypt`, `PyJWT`, `psutil`, `paramiko`, `pyarrow`, `pandas`, `python-dotenv`.
- **Frontend:** HTML5 (`<dialog>`), CSS3 (`:root` / `body.dark`), Vanilla JavaScript ES6, Fetch API.

## 2. Wymagania i środowisko

- **Python:** 3.10 lub nowszy.
- **Monitorowane maszyny:** minimum 2 maszyny o różnych systemach operacyjnych (`1× WINDOWS` + `1× LINUX` lub `MACOS`) w dwóch trybach połączenia (`1× LOCAL` + `1× SSH`).
- **Wymagane uprawnienia odczytu logów:**
  - **Windows:** uruchomienie serwera backendu w terminalu z uprawnieniami Administratora (lub konto w grupie *Czytelnicy dziennika zdarzeń*) w celu odczytu dziennika `Security` (`Event ID 4625`).
  - **Linux:** przynależność użytkownika do grupy `adm` lub `systemd-journal` (albo konfiguracja nieinteraktywnego `sudo -n`) w celu odczytu `journalctl`.

## 3. Instalacja, konfiguracja i uruchomienie (Quick Start)

### Backend (`http://127.0.0.1:8000`)

```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate | Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
python seed.py
python run.py
```

Wymagane zmienne w `backend/.env`:
- `SECRET_KEY` — klucz podpisu JWT (min. 32 znaki),
- `DATABASE_URL` — adres bazy SQLite (domyślnie `sqlite:///./siem.db`),
- `SSH_DEFAULT_USER`, `SSH_KEY_FILE` / `SSH_PASSWORD`, `SSH_TIMEOUT` — parametry połączeń zdalnych SSH,
- `TELEMETRY_WARN_CPU`, `TELEMETRY_WARN_RAM`, `TELEMETRY_WARN_DISK` — progi ostrzegawcze telemetrii (%).

Domyślne konta startowe (`seed.py`):
- Administrator (`ADMIN`): `admin` / `Admin123!`
- Analityk SOC (`ANALYST`): `analyst` / `Analyst123!`

### Frontend (`http://127.0.0.1:5500`)

```bash
cd frontend
python -m http.server 5500 --bind 127.0.0.1
```

## 4. Przegląd REST API

Pełna dokumentacja interaktywna dostępna jest pod adresem `http://127.0.0.1:8000/docs` (Swagger UI).

| Metoda i ścieżka | Uprawnienia | Opis |
| :--- | :--- | :--- |
| `POST /api/auth/register`, `POST /api/auth/login` | Publiczny | Rejestracja (`ANALYST`) i logowanie (JWT + cookie `HttpOnly`) |
| `GET /api/auth/me`, `POST /api/auth/logout` | Zalogowany | Dane bieżącego operatora i wylogowanie |
| `GET /api/hosts` | Zalogowany | Lista monitorowanych maszyn |
| `POST /api/hosts`, `PUT /api/hosts/{host_id}`, `DELETE /api/hosts/{host_id}` | `ADMIN` | Zarządzanie rejestrem maszyn |
| `GET /api/iocs` | Zalogowany | Lista adresów IP w Rejestrze Reputacji |
| `POST /api/iocs`, `PUT /api/iocs/{ioc_id}`, `DELETE /api/iocs/{ioc_id}` | `ADMIN` | Zarządzanie reputacją IP (`TRUSTED` / `BANNED` / `UNKNOWN`) |
| `GET /api/hosts/{host_id}/telemetry` | Zalogowany | Odczyt bieżących metryk zasobów maszyny |
| `POST /api/hosts/{host_id}/logs` | Zalogowany | Pobranie logów, zapis `.parquet` i korelacja SOC |
| `GET /api/alerts` | Zalogowany | Lista alertów z filtrami `severity` i `host_id` |

## 5. Reguły detekcji SOC i bezpieczeństwo

- **Rejestr Reputacji IP (`IPRegistry`):** nowe adresy otrzymują status `UNKNOWN` (alert `WARNING`), adresy `TRUSTED` nie generują alertów, a adresy `BANNED` eskalują incydenty do `CRITICAL`.
- **`BRUTE_FORCE`:** co najmniej 5 nieudanych prób z jednego niezaufanego IP w ruchomym oknie 5 minut (`pandas.rolling`) → `CRITICAL`.
- **`PRIVILEGED_ACCOUNT_ATTACK`:** próby na konta `root`, `admin`, `administrator` (eskalacja do `CRITICAL` od 3 prób w oknie 5 minut).
- **`CROSS_HOST_ATTACK`:** wykrycie aktywności tego samego niezaufanego IP na innej monitorowanej maszynie w ciągu 30 minut → `CRITICAL` i automatyczna zmiana statusu IP na `BANNED`.
- **Zabezpieczenia (OWASP Top 10:2025):** egzekwowanie RBAC (`401`/`403`), walidacja `ipaddress`/`Literal`/`Field`, `subprocess.run(..., shell=False)`, ochrona `STORAGE_DIR` przed Path Traversal, meta-tag `Content-Security-Policy` (`script-src 'self'`), renderowanie DOM wyłącznie przez `textContent`.

## 6. Weryfikacja i testy

Generowanie zdarzeń testowych na maszynie Linux (SSH):
```bash
python tools/trigger_ssh_events.py --host 127.0.0.1 --port 22 --count 6
python tools/trigger_ssh_events.py --host 127.0.0.1 --port 22 --count 1 --test-html-login
```

Generowanie zdarzeń testowych na maszynie Windows (Event ID 4625):
```powershell
powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 6
powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 2 -TestHtmlLogin
```

Po kliknięciu **Pobierz i analizuj logi** na karcie maszyny zdarzenia trafiają do pliku `.parquet` w `backend/storage/`, a skorelowane alerty pojawiają się w tabeli alertów wraz z bezpiecznym podglądem `raw_log` (znacznik `<img_src=x_onerror=alert(1)>` wyświetlany jako czysty tekst).

## 7. Autorzy

- Mikołaj Patynowski
