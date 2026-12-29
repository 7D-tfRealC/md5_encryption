"""Tầng database SQLite cho ứng dụng coffe.

Database chỉ lưu tên đăng nhập, salt và chuỗi hash MD5.
Mật khẩu gốc không bao giờ được ghi xuống database.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

# File database mặc định: <thư mục dự án>/data/coffe.db
# Được tạo tự động ở lần chạy đầu tiên, không cần cài đặt gì thêm
# vì sqlite3 nằm sẵn trong thư viện chuẩn của Python.
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "coffe.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    salt          TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);
"""


@dataclass(frozen=True)
class User:
    """Một bản ghi người dùng đọc từ database (không chứa mật khẩu gốc)."""

    id: int
    username: str
    password_hash: str
    salt: str
    created_at: str
    updated_at: str


def connect(db_path: str | Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Mở kết nối SQLite, tự tạo thư mục chứa file database nếu chưa có."""
    path = Path(db_path)
    if path.parent != Path(""):
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Tạo bảng users nếu chưa tồn tại. Chạy lại nhiều lần vẫn an toàn."""
    with connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=row["id"],
        username=row["username"],
        password_hash=row["password_hash"],
        salt=row["salt"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def create_user(
    db_path: str | Path, username: str, password_hash: str, salt: str
) -> User:
    """Chèn một người dùng mới. Ném sqlite3.IntegrityError nếu trùng username."""
    init_db(db_path)
    with connect(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
            (username, password_hash, salt),
        )
        user_id = cursor.lastrowid
    user = get_user_by_id(db_path, user_id)
    assert user is not None  # vừa chèn xong nên chắc chắn tồn tại
    return user


def get_user_by_id(db_path: str | Path, user_id: int) -> User | None:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_username(db_path: str | Path, username: str) -> User | None:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    return _row_to_user(row) if row else None


def list_users(db_path: str | Path) -> list[User]:
    init_db(db_path)
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    return [_row_to_user(row) for row in rows]


def update_password(
    db_path: str | Path, username: str, new_password_hash: str, new_salt: str
) -> None:
    """Cập nhật hash + salt mới (sinh salt mới mỗi lần đổi mật khẩu)."""
    init_db(db_path)
    with connect(db_path) as conn:
        conn.execute(
            """
            UPDATE users
               SET password_hash = ?, salt = ?, updated_at = datetime('now')
             WHERE username = ?
            """,
            (new_password_hash, new_salt, username),
        )
