"""Giao diện dòng lệnh (CLI) của ứng dụng coffe.

Chạy tương tác:        python -m coffe
Demo băm một chuỗi:    python -m coffe demo 123456
Chỉ định database:     python -m coffe --db duong/dan/coffe.db
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import database, security, service


def _print_menu() -> None:
    print()
    print("=" * 52)
    print("  COFFE - Demo bam mat khau bang MD5 (Python + SQLite)")
    print("=" * 52)
    print("  1. Dang ky tai khoan")
    print("  2. Dang nhap")
    print("  3. Doi mat khau")
    print("  4. Xem database (chi thay hash, khong thay mat khau goc)")
    print("  5. Demo bam MD5 mot chuoi bat ky")
    print("  0. Thoat")
    print("-" * 52)


def _prompt_register(db_path: Path) -> None:
    username = input("Ten dang nhap: ")
    password = getpass.getpass("Mat khau: ")
    confirm = getpass.getpass("Nhap lai mat khau: ")
    if password != confirm:
        print("[!] Hai lan nhap mat khau khong giong nhau.")
        return
    try:
        user = service.register(db_path, username, password)
    except service.CoffeError as exc:
        print(f"[!] {exc}")
        return
    print(f"[OK] Dang ky thanh cong cho '{user.username}'.")
    print(f"     Salt luu trong DB : {user.salt}")
    print(f"     Hash MD5 luu trong DB: {user.password_hash}")
    print("     (Mat khau goc khong duoc luu o bat ky dau.)")


def _prompt_login(db_path: Path) -> None:
    username = input("Ten dang nhap: ")
    password = getpass.getpass("Mat khau: ")
    try:
        user = service.login(db_path, username, password)
    except service.CoffeError as exc:
        print(f"[!] {exc}")
        return
    print(f"[OK] Xin chao {user.username}! Dang nhap thanh cong.")


def _prompt_change_password(db_path: Path) -> None:
    username = input("Ten dang nhap: ")
    old_password = getpass.getpass("Mat khau cu: ")
    new_password = getpass.getpass("Mat khau moi: ")
    confirm = getpass.getpass("Nhap lai mat khau moi: ")
    if new_password != confirm:
        print("[!] Hai lan nhap mat khau moi khong giong nhau.")
        return
    try:
        user = service.change_password(db_path, username, old_password, new_password)
    except service.CoffeError as exc:
        print(f"[!] {exc}")
        return
    print(f"[OK] Da doi mat khau cho '{user.username}' (salt va hash moi da duoc luu).")


def _show_users(db_path: Path) -> None:
    users = database.list_users(db_path)
    if not users:
        print("(Database dang trong, hay dang ky tai khoan dau tien.)")
        return
    print(f"{'ID':<4} {'Username':<16} {'Salt':<34} {'Password hash (MD5)'}")
    print("-" * 100)
    for user in users:
        print(f"{user.id:<4} {user.username:<16} {user.salt:<34} {user.password_hash}")
    print()
    print("Nhan xet: database chi chua salt + hash 32 ky tu hex.")
    print("Ke ca khi bi lo database, khong ai doc duoc mat khau goc tu bang nay")
    print("(tuy nhien MD5 qua nhanh nen van co the bi do bang brute-force - xem README).")


def _demo(text: str) -> None:
    digest = security.md5_hash(text)
    print(f"Chuoi goc : {text!r}")
    print(f"MD5       : {digest}")
    print(f"Do dai    : {len(digest)} ky tu hex = 128 bit")
    print("Bam lai cung mot chuoi luon cho cung mot ket qua,")
    print("nhung khong co cach nao 'giai ma' nguoc tu hash ra chuoi goc.")


def run_interactive(db_path: Path) -> int:
    database.init_db(db_path)
    print(f"Database: {db_path}")
    while True:
        _print_menu()
        try:
            choice = input("Chon chuc nang (0-5): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nTam biet!")
            return 0

        if choice == "1":
            _prompt_register(db_path)
        elif choice == "2":
            _prompt_login(db_path)
        elif choice == "3":
            _prompt_change_password(db_path)
        elif choice == "4":
            _show_users(db_path)
        elif choice == "5":
            _demo(input("Nhap chuoi can bam MD5: "))
        elif choice == "0":
            print("Tam biet!")
            return 0
        else:
            print("[!] Lua chon khong hop le, hay nhap so tu 0 den 5.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="coffe",
        description="Ung dung demo bam mat khau bang MD5 (Python + SQLite).",
    )
    parser.add_argument(
        "--db",
        default=str(database.DEFAULT_DB_PATH),
        help="Duong dan file database SQLite (mac dinh: data/coffe.db)",
    )
    subparsers = parser.add_subparsers(dest="command")
    demo_parser = subparsers.add_parser("demo", help="Bam MD5 mot chuoi va in ket qua")
    demo_parser.add_argument("text", help="Chuoi can bam, vi du: 123456")

    args = parser.parse_args(argv)

    # Console Windows mac dinh co the khong in duoc tieng Viet co dau
    # trong mot so truong hop; giao dien CLI dung tieng Viet khong dau
    # de chay on dinh o moi may. README.md giai thich day du co dau.
    if args.command == "demo":
        _demo(args.text)
        return 0
    return run_interactive(Path(args.db))


if __name__ == "__main__":
    sys.exit(main())
