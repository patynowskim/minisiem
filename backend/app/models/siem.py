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


# TODO (Etap 1): Zaimplementuj poniżej modele LogSource, LogArchive, IPRegistry oraz Alert.
