# Pakiet Startowy Projektu `miniSIEM` (Laboratoria 08–09)

Samowystarczalny szkielet aplikacji klient–serwer (**FastAPI + SQLAlchemy 2.0 + Apache Parquet + pandas + Vanilla JS ES6**). Pakiet uruchamia się od razu po instalacji zależności — bez ręcznego kopiowania plików z poprzednich laboratoriów.

## Szybkie uruchomienie (*Zero-Edit Boot*)

### 1. Uruchomienie serwera Backend (`http://127.0.0.1:8000`)
W terminalu przejdź do katalogu `backend/`, utwórz środowisko wirtualne, zainstaluj pakiety, zainicjalizuj bazę startową i uruchom serwer:

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
# Skopiuj plik .env.example do .env (cp .env.example .env lub Copy-Item .env.example .env)
python seed.py
python run.py
```

* Dokumentacja Swagger UI: `http://127.0.0.1:8000/docs`
* Konta startowe utworzone przez `seed.py`:
  * Administrator (`ADMIN`): login `admin`, hasło `Admin123!`
  * Analityk SOC (`ANALYST`): login `analyst`, hasło `Analyst123!`

> **Uwaga (Windows — odczyt dziennika `Security`):** W Etapie 3 lokalny odczyt zdarzeń `Event ID 4625` na systemie Windows wymaga uruchomienia terminala z serwerem `python run.py` z uprawnieniami **Administratora** (lub przynależności konta do grupy *Czytelnicy dziennika zdarzeń*).

### 2. Uruchomienie warstwy Frontend (`http://127.0.0.1:5500`)
Otwórz katalog `frontend/` i uruchom plik `frontend/index.html` za pomocą lokalnego serwera HTTP pod adresem **`http://127.0.0.1:5500`** (np. rozszerzenie **Live Server** w VS Code lub `python -m http.server 5500 --bind 127.0.0.1` w katalogu `frontend/`).

> **Uwaga:** Nie otwieraj `index.html` bezpośrednio z dysku (`file://`), ponieważ moduły ES6 (`type="module"`) oraz ciasteczka sesyjne `HttpOnly` (`SameSite=Lax`) wymagają protokołu HTTP i spójnej domeny z serwerem API (`127.0.0.1`).

## Moduły przeznaczone do rozbudowy

Pełne wymagania architektoniczne, kontrakty modeli/endpointów, etapy wykonawcze (Etapy 1–5) oraz warunki odbioru (*Definition of Done*) znajdują się w dokumencie **`miniSIEM_specyfikacja.md`**:

* **Backend (`backend/app/`):** `models/siem.py`, `schemas/siem.py`, `services/log_collector.py`, `services/log_analyzer.py`, `routers/siem.py`.
* **Frontend (`frontend/`):** meta-tag CSP w `index.html`, `js/api.js`, `js/app.js`, autorska warstwa wizualna w `style.css`.
* **Generatory zdarzeń testowych (`tools/`):** `trigger_win_events.ps1` (Windows Event ID 4625) oraz `trigger_ssh_events.py` (nieudane logowania SSH).
