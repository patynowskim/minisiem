"""
Schematy walidacji i serializacji Pydantic v2 dla systemu miniSIEM (app/schemas/siem.py).

Gotowy wzorzec w starterze:
- Schematy `HostCreate`, `HostUpdate`, `HostResponse` (przykład użycia `Field`, `Literal[...]`,
  `@field_validator` z modułem `ipaddress` oraz `ConfigDict(from_attributes=True)`).

TODO (Etap 1):
Wzorując się na schematach `Host*`, zaimplementuj pozostałe schematy (`IOCCreate`, `IOCUpdate`,
`IOCResponse`, `TelemetryResponse`, `LogFetchResponse`, `AlertResponse`) zgodnie z kontraktem
w `miniSIEM_specyfikacja.md` (Sekcja 3.2).
"""
import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


# =====================================================================
# 1. WZORZEC GOTOWY: Schematy dla monitorowanych maszyn (Host)
# =====================================================================

class HostCreate(BaseModel):
    hostname: str = Field(..., min_length=2, max_length=100)
    ip_address: str
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] = "WINDOWS"
    connection_mode: Literal["LOCAL", "SSH"] = "LOCAL"
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    is_active: bool = True

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i normalizuje adres IPv4/IPv6 (ValueError -> HTTP 422 w FastAPI)."""
        return str(ipaddress.ip_address(value.strip()))


class HostUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=2, max_length=100)
    ip_address: str | None = None
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] | None = None
    connection_mode: Literal["LOCAL", "SSH"] | None = None
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    is_active: bool | None = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


class HostResponse(BaseModel):
    id: int
    hostname: str
    ip_address: str
    os_type: str
    connection_mode: str
    ssh_user: str | None
    ssh_port: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 2. Schematy Rejestru IP — IOCCreate, IOCUpdate, IOCResponse
# =====================================================================

class IOCCreate(BaseModel):
    ip_address: str
    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] = "UNKNOWN"
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i normalizuje adres IPv4/IPv6 (ValueError -> HTTP 422 w FastAPI)."""
        return str(ipaddress.ip_address(value.strip()))


class IOCUpdate(BaseModel):
    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] | None = None
    notes: str | None = Field(default=None, max_length=255)


class IOCResponse(BaseModel):
    id: int
    ip_address: str
    status: str
    notes: str | None
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 3. Schematy TelemetryResponse, LogFetchResponse, AlertResponse
# =====================================================================

class TelemetryResponse(BaseModel):
    host_id: int
    hostname: str
    os_type: str
    connection_mode: str
    cpu_percent: float
    ram_percent: float
    disk_percent: float
    uptime: str
    status: Literal["OK", "WARNING", "OFFLINE"]
    checked_at: datetime


class LogFetchResponse(BaseModel):
    host_id: int
    fetched_records: int
    archive_file: str | None
    alerts_created: int


class AlertResponse(BaseModel):
    id: int
    host_id: int
    timestamp: datetime
    alert_type: str
    source_ip: str
    target_user: str
    severity: str
    message: str
    raw_log: str

    model_config = ConfigDict(from_attributes=True)
