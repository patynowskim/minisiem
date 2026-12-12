"""
Modele relacyjne SQLAlchemy 2.0 dla systemu miniSIEM (app/models/siem.py).

Gotowy wzorzec w starterze:
- `Host` (`hosts`) — rejestr monitorowanych maszyn (`LOCAL` / `SSH`; `WINDOWS` / `LINUX` / `MACOS`).

TODO (Etap 1):
Zaimplementuj 4 pozostałe modele ORM (`LogSource`, `LogArchive`, `IPRegistry`, `Alert`)
oraz relacje kaskadowe w modelu `Host` zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.1).
"""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text  # noqa: F401
from sqlalchemy.orm import Mapped, mapped_column, relationship  # noqa: F401

from app.database import Base


def utc_now() -> datetime:
    """Zwraca bieżący znacznik czasu UTC świadomy strefy czasowej."""
    return datetime.now(timezone.utc)


class Host(Base):
    """Wzorcowy model ORM monitorowanej maszyny (tabela `hosts`)."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    os_type: Mapped[str] = mapped_column(String(20), nullable=False)  # WINDOWS | LINUX | MACOS
    connection_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="LOCAL")  # LOCAL | SSH
    ssh_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    log_source: Mapped["LogSource | None"] = relationship(
        back_populates="host", cascade="all, delete-orphan", uselist=False
    )
    log_archives: Mapped[list["LogArchive"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class LogSource(Base):
    """Stan przyrostowego pobierania logów dla monitorowanej maszyny (`log_sources`)."""

    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    log_type: Mapped[str] = mapped_column(String(30), default="security", nullable=False)
    last_fetch: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    host: Mapped["Host"] = relationship(back_populates="log_source")


class LogArchive(Base):
    """Rejestr plików .parquet zapisanych w katalogu backend/storage/ (`log_archives`)."""

    __tablename__ = "log_archives"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    host: Mapped["Host"] = relationship(back_populates="log_archives")


class IPRegistry(Base):
    """Rejestr reputacji adresów IP (`ip_registry`)."""

    __tablename__ = "ip_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="UNKNOWN", nullable=False)
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Alert(Base):
    """Wykryte incydenty bezpieczeństwa (`alerts`)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    alert_type: Mapped[str] = mapped_column(String(50), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    target_user: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    raw_log: Mapped[str] = mapped_column(Text, nullable=False)

    host: Mapped["Host"] = relationship(back_populates="alerts")
