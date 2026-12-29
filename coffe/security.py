"""Các hàm băm mật khẩu bằng MD5 cho ứng dụng coffe.

LƯU Ý QUAN TRỌNG
----------------
MD5 là hàm *băm* (hash) một chiều, không phải *mã hóa* (encryption)
hai chiều: từ chuỗi hash không thể giải ngược ra mật khẩu gốc bằng
cách "giải mã". Khi đăng nhập, chương trình băm lại mật khẩu người
dùng vừa nhập rồi so sánh hai chuỗi hash với nhau.

MD5 ngày nay KHÔNG còn an toàn để lưu mật khẩu thật (nó quá nhanh,
dễ bị dò brute-force và đã có va chạm). Module này phục vụ mục đích
học tập theo yêu cầu của dự án. Với sản phẩm thật, hãy dùng
Argon2id, bcrypt, scrypt hoặc PBKDF2 (xem README.md).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets


def md5_hash(text: str) -> str:
    """Trả về chuỗi MD5 dạng hex (32 ký tự) của ``text``.

    Quá trình gồm 3 bước:
    1. Mã hóa chuỗi thành bytes theo UTF-8 (``text.encode("utf-8")``),
       vì MD5 làm việc trên bytes chứ không làm việc trên chuỗi.
    2. Đưa bytes vào thuật toán MD5 (``hashlib.md5(...)``), kết quả
       là một giá trị băm dài 128 bit.
    3. Biểu diễn 128 bit đó dưới dạng hex bằng ``hexdigest()``:
       mỗi ký tự hex chứa 4 bit nên ta được 128 / 4 = 32 ký tự,
       chỉ gồm các ký tự 0-9 và a-f.

    Ví dụ:
        >>> md5_hash("123456")
        'e10adc3949ba59abbe56e057f20f883e'
    """
    # usedforsecurity=False khai báo rõ đây là bản demo học tập,
    # đồng thời giúp chương trình chạy được trên các hệ thống
    # bật chế độ FIPS (nơi MD5 bị cấm dùng cho mục đích bảo mật).
    return hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()


def generate_salt() -> str:
    """Sinh một salt ngẫu nhiên 32 ký tự hex (16 byte = 128 bit).

    Salt là chuỗi ngẫu nhiên riêng cho từng người dùng, được trộn
    vào mật khẩu trước khi băm. Nhờ salt, hai người dùng đặt cùng
    một mật khẩu vẫn có hai chuỗi hash khác nhau trong database,
    và kẻ tấn công không thể dùng sẵn bảng tra cứu (rainbow table)
    để tra ngược hàng loạt mật khẩu cùng lúc.

    Salt KHÔNG phải bí mật: nó được lưu công khai cạnh chuỗi hash
    trong database. Dùng ``secrets`` (nguồn ngẫu nhiên an toàn)
    thay vì ``random``.
    """
    return secrets.token_hex(16)


def hash_password(password: str, salt: str) -> str:
    """Băm mật khẩu cùng salt theo công thức MD5("salt:mật_khẩu").

    Dấu hai chấm ngăn cách giúp tránh nhập nhằng giữa phần salt
    và phần mật khẩu (ví dụ salt="ab", mật khẩu="c" khác với
    salt="a", mật khẩu="bc").
    """
    return md5_hash(f"{salt}:{password}")


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """Kiểm tra mật khẩu nhập vào có khớp với hash đã lưu hay không.

    Cách kiểm tra: băm lại mật khẩu vừa nhập với đúng salt đã lưu,
    rồi so sánh với hash trong database. Hai hash bằng nhau nghĩa
    là mật khẩu đúng (với xác suất va chạm cực thấp).

    Dùng ``hmac.compare_digest`` thay vì ``==`` để thời gian so sánh
    không phụ thuộc vào vị trí ký tự khác nhau đầu tiên, tránh rò rỉ
    thông tin qua đo thời gian (timing attack).
    """
    actual_hash = hash_password(password, salt)
    return hmac.compare_digest(actual_hash, expected_hash)
