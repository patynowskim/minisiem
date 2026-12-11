"""
Pakiet routerów REST API systemu miniSIEM.
"""
from app.routers.auth import router as auth_router
from app.routers.siem import router as siem_router

__all__ = [
    "auth_router",
    "siem_router",
]
