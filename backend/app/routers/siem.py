"""
Główny router domenowy systemu miniSIEM (`app/routers/siem.py`).

Kontrakty tras, schematów wejścia/wyjścia, kodów HTTP oraz autoryzacji znajdują się
w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.4 oraz Etapy 1–4).
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.siem import Host
from app.models.user import User
from app.schemas.siem import HostCreate, HostResponse, HostUpdate

router = APIRouter(prefix="/api")


# =====================================================================
# 1. WZORZEC GOTOWY: Zarządzanie monitorowanymi maszynami (/api/hosts)
#    Zwróć uwagę na kontrolę dostępu (wzorzec z Wykładu 03):
#    - każda trasa wymaga aktywnej sesji: Depends(get_current_user) -> 401
#    - operacje POST / PUT / DELETE dodatkowo weryfikują rolę:
#      if current_user.role != "ADMIN": raise HTTPException(403, ...)
#    Zastosuj ten sam wzorzec w pozostałych endpointach poniżej!
# =====================================================================

@router.get(
    "/hosts",
    response_model=list[HostResponse],
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Pobranie listy monitorowanych maszyn",
)
def list_hosts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Host]:
    stmt = select(Host).order_by(Host.id.asc())
    return list(db.scalars(stmt).all())


@router.post(
    "/hosts",
    response_model=HostResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Hosts"],
    summary="Dodanie nowej maszyny do monitorowania",
)
def create_host(
    payload: HostCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    duplicate_stmt = select(Host).where(
        Host.ip_address == payload.ip_address,
        Host.ssh_port == payload.ssh_port,
        Host.connection_mode == payload.connection_mode,
    )
    if db.scalars(duplicate_stmt).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maszyna o podanym adresie IP, porcie i trybie połączenia już istnieje.",
        )

    host = Host(
        hostname=payload.hostname.strip(),
        ip_address=payload.ip_address.strip(),
        os_type=payload.os_type.upper(),
        connection_mode=payload.connection_mode.upper(),
        ssh_user=payload.ssh_user.strip() if payload.ssh_user else None,
        ssh_port=payload.ssh_port,
        is_active=payload.is_active,
    )
    db.add(host)
    db.commit()
    db.refresh(host)
    return host


@router.put(
    "/hosts/{host_id}",
    response_model=HostResponse,
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Aktualizacja parametrów monitorowanej maszyny",
)
def update_host(
    host_id: int,
    payload: HostUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    if payload.hostname is not None:
        host.hostname = payload.hostname.strip()
    if payload.ip_address is not None:
        host.ip_address = payload.ip_address.strip()
    if payload.os_type is not None:
        host.os_type = payload.os_type.upper()
    if payload.connection_mode is not None:
        host.connection_mode = payload.connection_mode.upper()
    if payload.ssh_user is not None:
        host.ssh_user = payload.ssh_user.strip() or None
    if payload.ssh_port is not None:
        host.ssh_port = payload.ssh_port
    if payload.is_active is not None:
        host.is_active = payload.is_active

    db.commit()
    db.refresh(host)
    return host


@router.delete(
    "/hosts/{host_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Hosts"],
    summary="Usunięcie maszyny wraz z powiązanymi źródłami, archiwami i alertami",
)
def delete_host(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    db.delete(host)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# =====================================================================
# 2. TODO (Etap 1): Rejestr reputacji adresów IP (/api/iocs)
#    Na wzór sekcji /api/hosts zabezpiecz wszystkie trasy przez Depends(get_current_user),
#    a w POST / PUT / DELETE dodatkowo sprawdź `if current_user.role != "ADMIN":` (403 Forbidden).
#    Po dodaniu modelu IPRegistry i schematów IOC* podepnij response_model
#    oraz typy payload: IOCCreate / IOCUpdate.
# =====================================================================

@router.get(
    "/iocs",
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Pobranie listy wpisów z rejestru adresów IP",
)
def list_iocs(
    db: Session = Depends(get_db),
    # TODO (Etap 1 — RBAC): wymuś aktywną sesję przez Depends(get_current_user)
):
    # TODO (Etap 1): Zwróć listę wpisów rejestru IP posortowaną malejąco wg czasu ostatniej aktywności (`IOCResponse`).
    _ = db
    return []


@router.post(
    "/iocs",
    status_code=status.HTTP_201_CREATED,
    tags=["IP Registry (IoC)"],
    summary="Dodanie nowego adresu IP do rejestru (TRUSTED / BANNED / UNKNOWN)",
)
def create_ioc(
    payload: dict,
    db: Session = Depends(get_db),
    # TODO (Etap 1 — RBAC): dodaj Depends(get_current_user) i sprawdź `if current_user.role != "ADMIN":` (403)
):
    # TODO (Etap 1): Zmień typ `payload` na `IOCCreate`, dodaj `response_model=IOCResponse`,
    # sprawdź unikalność `ip_address` (400 Bad Request przy duplikacie) i zapisz rekord `IPRegistry`.
    _ = (payload, db)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Endpoint POST /api/iocs oczekuje na implementację w Etapie 1 (routers/siem.py).",
    )


@router.put(
    "/iocs/{ioc_id}",
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Aktualizacja statusu lub notatki dla adresu IP",
)
def update_ioc(
    ioc_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    # TODO (Etap 1 — RBAC): dodaj Depends(get_current_user) i sprawdź `if current_user.role != "ADMIN":` (403)
):
    # TODO (Etap 1): Zmień typ `payload` na `IOCUpdate`, dodaj `response_model=IOCResponse`,
    # pobierz rekord `IPRegistry` (404 jeśli brak), zaktualizuj pola oraz `last_seen` (UTC) i zapisz zmiany.
    _ = (ioc_id, payload, db)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Endpoint PUT /api/iocs/{ioc_id} oczekuje na implementację w Etapie 1 (routers/siem.py).",
    )


@router.delete(
    "/iocs/{ioc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["IP Registry (IoC)"],
    summary="Usunięcie wpisu z rejestru adresów IP",
)
def delete_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
    # TODO (Etap 1 — RBAC): dodaj Depends(get_current_user) i sprawdź `if current_user.role != "ADMIN":` (403)
) -> Response:
    # TODO (Etap 1): Pobierz rekord `IPRegistry` (404 jeśli brak), usuń go z bazy i zwróć 204 No Content.
    _ = (ioc_id, db)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Endpoint DELETE /api/iocs/{ioc_id} oczekuje na implementację w Etapie 1 (routers/siem.py).",
    )


# =====================================================================
# 3. TODO (Etapy 2–4): Telemetria, 6-etapowy potok ETL logów oraz odczyt alertów
#    Pamiętaj o egzekwowaniu autoryzacji Depends(get_current_user) na każdej trasie!
# =====================================================================

@router.get(
    "/hosts/{host_id}/telemetry",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie bieżących metryk zasobów maszyny (CPU, RAM, Dysk, Uptime)",
)
def get_host_telemetry(
    host_id: int,
    db: Session = Depends(get_db),
    # TODO (Etap 1/2 — RBAC): wymuś aktywną sesję przez Depends(get_current_user)
):
    """
    TODO (Etap 2):
    Pobierz bieżącą telemetrię wskazanej maszyny i zwróć `TelemetryResponse`
    zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.4 i Etap 2).
    """
    _ = (host_id, db)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Endpoint telemetrii oczekuje na implementację w Etapie 2 (routers/siem.py).",
    )


@router.post(
    "/hosts/{host_id}/logs",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    # TODO (Etap 1/3 — RBAC): wymuś aktywną sesję przez Depends(get_current_user)
):
    """
    TODO (Etap 3 i Etap 4 — Orkiestracja 6-etapowego potoku ETL i korelacji SOC):
    Po dodaniu schematu podepnij `response_model=LogFetchResponse` i zrealizuj kolejno:
      - Krok 1 (Etap 3): pobierz `Host` (404 jeśli brak) oraz odczytaj lub utwórz rekord `LogSource` (znacznik ostatniego odczytu `last_fetch`).
      - Krok 2 (Etap 3): wywołaj `LogCollector.collect_host_logs(host, last_fetch, ssh_client)`
                         (błędy SSH przechwytuj w `try ... except` -> HTTP 502/503).
      - Krok 3 (Etap 3): jeśli pobrano >= 1 rekord, najpierw zapisz archiwum przez
                         `LogAnalyzer.save_logs_to_parquet(records, host.id)`, dodaj wpis `LogArchive`
                         i zaktualizuj `LogSource.last_fetch` na bieżący czas UTC.
      - Kroki 4–5 (Etap 4): wywołaj `LogAnalyzer.analyze_parquet(db, host.id, filename)`
                            (filtracja, reputacja `IPRegistry` oraz reguły korelacji SOC w `pandas`).
      - Krok 6 (Etap 4): zapisz wygenerowane obiekty `Alert` w bazie (`db.commit()`) i zwróć
                         `LogFetchResponse(host_id=..., fetched_records=..., archive_file=..., alerts_created=...)`.
    """
    _ = (host_id, db)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Potok pobierania i analizy logów oczekuje na implementację w Etapie 3 i 4 (routers/siem.py).",
    )


@router.get(
    "/alerts",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    severity: str | None = Query(default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    # TODO (Etap 1/4 — RBAC): wymuś aktywną sesję przez Depends(get_current_user)
):
    """
    TODO (Etap 4):
    Zwróć listę alertów (`list[AlertResponse]`) posortowaną od najnowszych,
    z uwzględnieniem opcjonalnych filtrów `severity` oraz `host_id`.
    """
    _ = (severity, host_id, db)
    return []
