-- Schema database SQLite cua ung dung coffe.
-- Ung dung tu tao bang nay o lan chay dau tien (xem coffe/database.py),
-- file nay de doc tham khao hoac tao thu cong neu muon.
--
-- Nguyen tac: chi luu salt + hash MD5, tuyet doi khong luu mat khau goc.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,   -- ten dang nhap, khong trung nhau
    password_hash TEXT    NOT NULL,          -- MD5("salt:mat_khau"), 32 ky tu hex
    salt          TEXT    NOT NULL,          -- chuoi ngau nhien rieng cua tung user, 32 ky tu hex
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);
