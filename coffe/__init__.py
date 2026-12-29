"""coffe - ứng dụng demo băm mật khẩu bằng MD5 (Python + SQLite).

Xem README.md để hiểu toàn bộ quá trình: vì sao MD5 là hàm băm
một chiều chứ không phải mã hóa, salt dùng để làm gì, và vì sao
không nên dùng MD5 cho mật khẩu thật.
"""

__all__ = ["database", "security", "service", "cli"]
__version__ = "1.0.0"
