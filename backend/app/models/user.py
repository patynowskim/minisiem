"""
Model bazy danych reprezentujący użytkownika aplikacji (User).

Wersja dla miniSIEM:
- Zachowuje pełną zgodność z modułem uwierzytelniania z Laboratorium 03 (`auth.py`, `dependencies.py`).
- Rozszerza model o kolumnę `role` (`"ADMIN"` | `"ANALYST"`, domyślnie `"ANALYST"`).
"""
from sqlalchemy import Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="ANALYST")  # ADMIN | ANALYST
