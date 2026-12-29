"""Kiểm thử tự động cho ứng dụng coffe.

Chạy:  python -m unittest discover -s tests -v
Chỉ dùng thư viện chuẩn (unittest + tempfile), không cần cài thêm gì.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from coffe import database, security, service

HEX_32 = re.compile(r"^[0-9a-f]{32}$")


class TestMd5Hash(unittest.TestCase):
    def test_known_vectors(self) -> None:
        # Các giá trị MD5 chuẩn, kiểm chứng được ở bất kỳ đâu.
        self.assertEqual(security.md5_hash(""), "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(
            security.md5_hash("123456"), "e10adc3949ba59abbe56e057f20f883e"
        )
        self.assertEqual(
            security.md5_hash("password"), "5f4dcc3b5aa765d61d8327deb882cf99"
        )

    def test_output_is_32_hex_chars(self) -> None:
        for text in ["a", "coffe123", "mật khẩu tiếng Việt", "x" * 1000]:
            self.assertRegex(security.md5_hash(text), HEX_32)

    def test_deterministic(self) -> None:
        self.assertEqual(security.md5_hash("coffe"), security.md5_hash("coffe"))

    def test_small_change_changes_hash_completely(self) -> None:
        # Hiệu ứng thác lũ (avalanche): đổi 1 ký tự, hash đổi hẳn.
        self.assertNotEqual(security.md5_hash("coffe123"), security.md5_hash("coffe124"))


class TestSaltedPassword(unittest.TestCase):
    def test_salt_is_32_hex_and_random(self) -> None:
        salts = {security.generate_salt() for _ in range(50)}
        self.assertEqual(len(salts), 50)
        for salt in salts:
            self.assertRegex(salt, HEX_32)

    def test_same_password_different_salt_different_hash(self) -> None:
        hash_a = security.hash_password("coffe123", security.generate_salt())
        hash_b = security.hash_password("coffe123", security.generate_salt())
        self.assertNotEqual(hash_a, hash_b)

    def test_verify_password(self) -> None:
        salt = security.generate_salt()
        digest = security.hash_password("coffe123", salt)
        self.assertTrue(security.verify_password("coffe123", salt, digest))
        self.assertFalse(security.verify_password("sai-mat-khau", salt, digest))
        self.assertFalse(security.verify_password("coffe123", "salt-khac", digest))


class TestRegisterLogin(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test_coffe.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_register_stores_hash_not_plain_password(self) -> None:
        user = service.register(self.db_path, "dat", "coffe123")
        self.assertRegex(user.password_hash, HEX_32)
        self.assertRegex(user.salt, HEX_32)
        self.assertNotEqual(user.password_hash, "coffe123")
        # Hash trong DB phải đúng công thức MD5("salt:mật_khẩu").
        self.assertEqual(
            user.password_hash, security.md5_hash(f"{user.salt}:coffe123")
        )

    def test_two_users_same_password_have_different_hashes(self) -> None:
        user_a = service.register(self.db_path, "user_a", "cung-mat-khau")
        user_b = service.register(self.db_path, "user_b", "cung-mat-khau")
        self.assertNotEqual(user_a.salt, user_b.salt)
        self.assertNotEqual(user_a.password_hash, user_b.password_hash)

    def test_login_success_and_failure(self) -> None:
        service.register(self.db_path, "dat", "coffe123")
        self.assertEqual(service.login(self.db_path, "dat", "coffe123").username, "dat")
        with self.assertRaises(service.AuthenticationError):
            service.login(self.db_path, "dat", "sai-mat-khau")
        with self.assertRaises(service.AuthenticationError):
            service.login(self.db_path, "khong-ton-tai", "coffe123")

    def test_duplicate_username_rejected(self) -> None:
        service.register(self.db_path, "dat", "coffe123")
        with self.assertRaises(service.DuplicateUsernameError):
            service.register(self.db_path, "dat", "mat-khau-khac")

    def test_validation(self) -> None:
        with self.assertRaises(service.ValidationError):
            service.register(self.db_path, "ab", "coffe123")  # username quá ngắn
        with self.assertRaises(service.ValidationError):
            service.register(self.db_path, "ten co dau cach", "coffe123")
        with self.assertRaises(service.ValidationError):
            service.register(self.db_path, "dat", "12345")  # mật khẩu quá ngắn

    def test_change_password(self) -> None:
        before = service.register(self.db_path, "dat", "coffe123")
        after = service.change_password(
            self.db_path, "dat", "coffe123", "mat-khau-moi"
        )
        # Salt và hash đều mới; mật khẩu cũ không đăng nhập được nữa.
        self.assertNotEqual(before.salt, after.salt)
        self.assertNotEqual(before.password_hash, after.password_hash)
        with self.assertRaises(service.AuthenticationError):
            service.login(self.db_path, "dat", "coffe123")
        self.assertEqual(
            service.login(self.db_path, "dat", "mat-khau-moi").username, "dat"
        )

    def test_change_password_requires_old_password(self) -> None:
        service.register(self.db_path, "dat", "coffe123")
        with self.assertRaises(service.AuthenticationError):
            service.change_password(self.db_path, "dat", "sai-roi", "mat-khau-moi")

    def test_database_file_created_and_users_listed(self) -> None:
        service.register(self.db_path, "dat", "coffe123")
        service.register(self.db_path, "linh", "tra-sua-456")
        self.assertTrue(self.db_path.exists())
        self.assertEqual(
            [u.username for u in database.list_users(self.db_path)], ["dat", "linh"]
        )


if __name__ == "__main__":
    unittest.main()
