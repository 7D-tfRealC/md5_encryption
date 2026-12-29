"""Tầng nghiệp vụ của coffe: đăng ký, đăng nhập, đổi mật khẩu.

Tầng này nối phần băm MD5 (security.py) với database (database.py)
và là nơi duy nhất quyết định một mật khẩu có hợp lệ hay không.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from . import database, security

_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.\-]{3,30}$")
MIN_PASSWORD_LENGTH = 6


class CoffeError(Exception):
    """Lỗi nghiệp vụ chung của ứng dụng coffe."""


class ValidationError(CoffeError):
    """Dữ liệu nhập vào không hợp lệ."""


class DuplicateUsernameError(CoffeError):
    """Tên đăng nhập đã tồn tại."""


class AuthenticationError(CoffeError):
    """Đăng nhập thất bại (sai tên đăng nhập hoặc sai mật khẩu)."""


def _validate_username(username: str) -> str:
    username = username.strip()
    if not _USERNAME_PATTERN.match(username):
        raise ValidationError(
            "Tên đăng nhập phải dài 3-30 ký tự, chỉ gồm chữ, số, "
            "dấu gạch dưới, dấu chấm hoặc dấu gạch ngang."
        )
    return username


def _validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Mật khẩu phải dài ít nhất {MIN_PASSWORD_LENGTH} ký tự."
        )


def register(db_path: str | Path, username: str, password: str) -> database.User:
    """Đăng ký tài khoản mới.

    Các bước:
    1. Kiểm tra định dạng tên đăng nhập và độ dài mật khẩu.
    2. Sinh salt ngẫu nhiên riêng cho người dùng này.
    3. Tính password_hash = MD5("salt:mật_khẩu").
    4. Chỉ lưu username + salt + password_hash vào database.
       Mật khẩu gốc bị bỏ đi ngay sau bước 3.
    """
    username = _validate_username(username)
    _validate_password(password)

    salt = security.generate_salt()
    password_hash = security.hash_password(password, salt)
    try:
        return database.create_user(db_path, username, password_hash, salt)
    except sqlite3.IntegrityError as exc:
        raise DuplicateUsernameError(
            f"Tên đăng nhập '{username}' đã tồn tại, hãy chọn tên khác."
        ) from exc


def login(db_path: str | Path, username: str, password: str) -> database.User:
    """Đăng nhập: băm lại mật khẩu nhập vào và so với hash đã lưu.

    Thông báo lỗi cố ý dùng chung một câu cho cả hai trường hợp
    "không có tài khoản" và "sai mật khẩu", để kẻ tấn công không
    dò được tên đăng nhập nào đang tồn tại.
    """
    user = database.get_user_by_username(db_path, username.strip())
    if user is None or not security.verify_password(
        password, user.salt, user.password_hash
    ):
        raise AuthenticationError("Tên đăng nhập hoặc mật khẩu không đúng.")
    return user


def change_password(
    db_path: str | Path, username: str, old_password: str, new_password: str
) -> database.User:
    """Đổi mật khẩu sau khi xác thực mật khẩu cũ.

    Mỗi lần đổi mật khẩu đều sinh salt mới, nên hash mới không
    liên quan gì tới hash cũ ngay cả khi mật khẩu mới trùng mật khẩu cũ.
    """
    user = login(db_path, username, old_password)
    _validate_password(new_password)

    new_salt = security.generate_salt()
    new_hash = security.hash_password(new_password, new_salt)
    database.update_password(db_path, user.username, new_hash, new_salt)

    updated = database.get_user_by_username(db_path, user.username)
    assert updated is not None
    return updated
