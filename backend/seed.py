"""
Skrypt pomocniczy inicjalizujący bazę danych SQLite (siem.db),
konta startowe ('admin' z rolą ADMIN oraz 'analyst' z rolą ANALYST)
oraz lokalny wpis hosta.

Uruchomienie w katalogu backend/:
    python seed.py
"""
import platform
import socket
from sqlalchemy import inspect, select, text

from app.database import engine, SessionLocal, Base
import app.models  # noqa: F401 - rejestracja metadanych wszystkich modeli
from app.models.user import User
from app.models.siem import Host
from app.core.security import hash_password

DEFAULT_USERS: list[tuple[str, str, str]] = [
    ("admin", "Admin123!", "ADMIN"),
    ("analyst", "Analyst123!", "ANALYST"),
]


def detect_local_os() -> str:
    sys_name = platform.system().upper()
    if "WINDOWS" in sys_name:
        return "WINDOWS"
    if "DARWIN" in sys_name:
        return "MACOS"
    return "LINUX"


def run_seed() -> None:
    Base.metadata.create_all(bind=engine)

    user_cols = {col["name"] for col in inspect(engine).get_columns("users")}
    if "role" not in user_cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'ANALYST'"))

    with SessionLocal() as db:
        for username, plain_password, role in DEFAULT_USERS:
            existing_user = db.scalars(
                select(User).where(User.username == username)
            ).first()

            if not existing_user:
                user_obj = User(
                    username=username,
                    hashed_password=hash_password(plain_password),
                    role=role,
                )
                db.add(user_obj)
                print(
                    f"[OK] Utworzono konto startowe: '{username}' "
                    f"(hasło: '{plain_password}', rola: '{role}')"
                )
            else:
                if existing_user.role != role:
                    existing_user.role = role
                print(f"[INFO] Konto '{username}' (rola: '{role}') już istnieje w bazie.")

        existing_local = db.scalars(
            select(Host).where(Host.connection_mode == "LOCAL")
        ).first()

        if not existing_local:
            local_host = Host(
                hostname=socket.gethostname() or "localhost-node",
                ip_address="127.0.0.1",
                os_type=detect_local_os(),
                connection_mode="LOCAL",
                ssh_user=None,
                ssh_port=22,
                is_active=True,
            )
            db.add(local_host)
            print(f"[OK] Dodano maszynę lokalną: {local_host.hostname} ({local_host.os_type}, LOCAL)")

        db.commit()


if __name__ == "__main__":
    run_seed()
