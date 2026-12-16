"""
Główny router domenowy systemu miniSIEM (`app/routers/siem.py`).

Kontrakty tras, schematów wejścia/wyjścia, kodów HTTP oraz autoryzacji znajdują się
w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.4 oraz Etapy 1–4).
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.siem import Alert, Host, IPRegistry, LogArchive, LogSource
from app.models.user import User
from app.schemas.siem import (
    AlertResponse,
    HostCreate,
    HostResponse,
    HostUpdate,
    IOCCreate,
    IOCResponse,
    IOCUpdate,
    LogFetchResponse,
    TelemetryResponse,
)
from app.services.log_analyzer import LogAnalyzer
from app.services.log_collector import LogCollector

router = APIRouter(prefix="/api")


def _require_admin(current_user: User) -> None:
    """Weryfikuje uprawnienia administratora (HTTP 403 Forbidden)."""
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )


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
# 2. Rejestr reputacji adresów IP (/api/iocs)
# =====================================================================

@router.get(
    "/iocs",
    response_model=list[IOCResponse],
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Pobranie listy wpisów z rejestru adresów IP",
)
def list_iocs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[IPRegistry]:
    _ = current_user
    stmt = select(IPRegistry).order_by(IPRegistry.last_seen.desc())
    return list(db.scalars(stmt).all())


@router.post(
    "/iocs",
    response_model=IOCResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["IP Registry (IoC)"],
    summary="Dodanie nowego adresu IP do rejestru (TRUSTED / BANNED / UNKNOWN)",
)
def create_ioc(
    payload: IOCCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    _require_admin(current_user)

    existing = db.scalars(
        select(IPRegistry).where(IPRegistry.ip_address == payload.ip_address)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Adres IP {payload.ip_address} istnieje już w rejestrze.",
        )

    ioc = IPRegistry(
        ip_address=payload.ip_address,
        status=payload.status,
        notes=payload.notes.strip() if payload.notes else None,
        last_seen=datetime.now(timezone.utc),
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


@router.put(
    "/iocs/{ioc_id}",
    response_model=IOCResponse,
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Aktualizacja statusu lub notatki dla adresu IP",
)
def update_ioc(
    ioc_id: int,
    payload: IOCUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    _require_admin(current_user)

    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu IoC o ID={ioc_id}.",
        )

    if payload.status is not None:
        ioc.status = payload.status
    if payload.notes is not None:
        ioc.notes = payload.notes.strip() or None
    ioc.last_seen = datetime.now(timezone.utc)

    db.commit()
    db.refresh(ioc)
    return ioc


@router.delete(
    "/iocs/{ioc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["IP Registry (IoC)"],
    summary="Usunięcie wpisu z rejestru adresów IP",
)
def delete_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    _require_admin(current_user)

    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu IoC o ID={ioc_id}.",
        )

    db.delete(ioc)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# =====================================================================
# 3. TODO (Etapy 2–4): Telemetria, 6-etapowy potok ETL logów oraz odczyt alertów
#    Pamiętaj o egzekwowaniu autoryzacji Depends(get_current_user) na każdej trasie!
# =====================================================================

@router.get(
    "/hosts/{host_id}/telemetry",
    response_model=TelemetryResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie bieżących metryk zasobów maszyny (CPU, RAM, Dysk, Uptime)",
)
def get_host_telemetry(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Pobiera bieżącą telemetrię wskazanej maszyny (LOCAL lub SSH)."""
    _ = current_user
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    try:
        return LogCollector.collect_host_telemetry(host)
    except (ConnectionError, TimeoutError, RuntimeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd odczytu telemetrii z maszyny {host.hostname}: {exc}",
        ) from exc


@router.post(
    "/hosts/{host_id}/logs",
    response_model=LogFetchResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> LogFetchResponse:
    """Orkiestruje 6-etapowy potok ETL: pobranie logów, archiwizację Parquet i korelację SOC."""
    _ = current_user
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    log_source = db.scalars(select(LogSource).where(LogSource.host_id == host.id)).first()
    if log_source is None:
        log_source = LogSource(host_id=host.id, log_type="security", last_fetch=None)
        db.add(log_source)
        db.flush()

    try:
        records = LogCollector.collect_host_logs(host, last_fetch=log_source.last_fetch)
    except (ConnectionError, TimeoutError, RuntimeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd pobierania logów z maszyny {host.hostname}: {exc}",
        ) from exc

    if not records:
        db.commit()
        return LogFetchResponse(
            host_id=host.id,
            fetched_records=0,
            archive_file=None,
            alerts_created=0,
        )

    filename, count = LogAnalyzer.save_logs_to_parquet(records, host.id)
    db.add(LogArchive(host_id=host.id, filename=filename, record_count=count))
    log_source.last_fetch = datetime.now(timezone.utc)
    db.commit()

    alerts = LogAnalyzer.analyze_parquet(db, host.id, filename)
    if alerts:
        db.add_all(alerts)
    db.commit()

    return LogFetchResponse(
        host_id=host.id,
        fetched_records=count,
        archive_file=filename,
        alerts_created=len(alerts),
    )


@router.get(
    "/alerts",
    response_model=list[AlertResponse],
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    severity: str | None = Query(default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Alert]:
    """Zwraca listę alertów posortowaną malejąco według czasu wystąpienia."""
    _ = current_user
    stmt = select(Alert)
    if severity:
        stmt = stmt.where(Alert.severity == severity.strip().upper())
    if host_id is not None:
        stmt = stmt.where(Alert.host_id == host_id)
    stmt = stmt.order_by(Alert.timestamp.desc(), Alert.id.desc())
    return list(db.scalars(stmt).all())
