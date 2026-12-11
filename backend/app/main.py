"""
Główny moduł aplikacji FastAPI dla systemu miniSIEM.

Gotowe w starterze (Zero-Edit Boot):
- Automatyczna inicjalizacja tabel SQLAlchemy 2.0 w cyklu życia `lifespan`.
- Konfiguracja polityki CORS zezwalająca na przesyłanie ciasteczek `HttpOnly` (`allow_credentials=True`).
- Rejestracja routera uwierzytelniania (`auth_router`) oraz routera domenowego (`siem_router`).
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import CORS_ORIGINS
from app.database import engine, Base
import app.models  # noqa: F401 - rejestracja metadanych wszystkich modeli w Base.metadata
from app.routers import auth_router, siem_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="miniSIEM REST API",
    description=(
        "System monitorowania telemetrii maszyn (LOCAL / SSH), przyrostowego pobierania "
        "i archiwizacji logów w Apache Parquet oraz korelacji zdarzeń w bibliotece pandas."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(siem_router)


@app.get("/", tags=["Health"])
def root() -> dict:
    """Endpoint kontrolny stanu serwera."""
    return {
        "status": "online",
        "service": "miniSIEM REST API",
        "docs_url": "/docs",
        "endpoints": {
            "auth": "/api/auth",
            "hosts": "/api/hosts",
            "iocs": "/api/iocs",
            "alerts": "/api/alerts",
        },
    }
