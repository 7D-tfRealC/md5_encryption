# md5_encryption — Ứng dụng `coffe`: băm mật khẩu bằng MD5 với Python + SQLite

Dự án học tập minh họa **toàn bộ quá trình xử lý mật khẩu bằng MD5**: từ lúc
người dùng đăng ký, mật khẩu được trộn salt, băm thành chuỗi 32 ký tự hex,
lưu vào database, cho tới lúc đăng nhập chương trình băm lại và so
sánh để xác thực — mà không bao giờ lưu mật khẩu gốc.

## 🚀 Chạy thử ngay trên Web (không cần cài đặt)

### 👉 https://7d-tfrealc.github.io/md5_encryption/

Mở link trên là dùng được ngay: đăng ký, đăng nhập, đổi mật khẩu, xem
database và demo băm MD5 trực tiếp trên trình duyệt. Bản Web viết bằng
HTML/CSS/JavaScript thuần, thuật toán MD5 tự viết trong `assets/md5.js`
(cho kết quả khớp hoàn toàn với `hashlib.md5` của Python), database nằm
trong `localStorage` của trình duyệt bạn đang dùng nên mỗi trình duyệt/máy
có dữ liệu riêng. Repo còn có bản Python + SQLite chạy local trong thư
mục `coffe/` cho ai muốn xem cách làm phía máy chủ.

> ⚠️ **Đọc trước khi dùng**
>
> 1. MD5 là hàm **băm (hash) một chiều**, không phải **mã hóa (encryption)**
>    hai chiều. Tên repo là `md5_encryption` theo yêu cầu đặt tên, nhưng về
>    mặt kỹ thuật chính xác thì đây là *băm mật khẩu*, và không có cách
>    "giải mã" ngược từ hash ra mật khẩu gốc.
> 2. MD5 **không còn an toàn** để lưu mật khẩu thật: nó quá nhanh (máy tính
>    hiện đại dò được hàng tỉ hash mỗi giây) và đã bị tìm thấy va chạm
>    (collision). Dự án này chỉ để **học cách hệ thống đăng nhập hoạt động**.
>    Với sản phẩm thật, hãy dùng **Argon2id, bcrypt, scrypt hoặc PBKDF2**
>    (mục 9). Tuyệt đối không dùng lại mật khẩu thật của bạn để thử demo này.

---

## Mục lục

1. [Ứng dụng coffe làm được gì](#1-ứng-dụng-coffe-làm-được-gì)
2. [Cấu trúc thư mục](#2-cấu-trúc-thư-mục)
3. [Cách chạy](#3-cách-chạy)
4. [MD5 là gì, hoạt động ra sao](#4-md5-là-gì-hoạt-động-ra-sao)
5. [Toàn bộ quá trình băm mật khẩu trong coffe](#5-toàn-bộ-quá-trình-băm-mật-khẩu-trong-coffe)
6. [Thiết kế database](#6-thiết-kế-database)
7. [Ví dụ thực tế từng bước](#7-ví-dụ-thực-tế-từng-bước)
8. [Kiểm thử](#8-kiểm-thử)
9. [Vì sao MD5 không an toàn cho mật khẩu thật](#9-vì-sao-md5-không-an-toàn-cho-mật-khẩu-thật)
10. [Quá trình thực hiện dự án này](#10-quá-trình-thực-hiện-dự-án-này)
11. [Câu hỏi thường gặp](#11-câu-hỏi-thường-gặp)

---

## 1. Ứng dụng coffe làm được gì

`coffe` là ứng dụng dòng lệnh viết bằng **Python thuần, chỉ dùng thư viện
chuẩn** (`hashlib`, `secrets`, `sqlite3`, `getpass`, `argparse`) — không cần
cài thêm bất kỳ thư viện nào, không dùng ORM, SQL viết tay.

| Chức năng | Mô tả |
|---|---|
| Đăng ký tài khoản | Nhập tên đăng nhập + mật khẩu (ẩn khi gõ), chương trình sinh salt, băm MD5 và lưu hash vào database |
| Đăng nhập | Băm lại mật khẩu vừa nhập với salt đã lưu, so sánh với hash trong database |
| Đổi mật khẩu | Xác thực mật khẩu cũ, sinh salt mới, lưu hash mới |
| Xem database | Liệt kê username, salt, hash để thấy rõ database **không chứa mật khẩu gốc** |
| Demo MD5 | Nhập chuỗi bất kỳ, xem chuỗi hash MD5 32 ký tự hex của nó |

## 2. Cấu trúc thư mục

```text
md5_encryption/
├── README.md              <- file này: giải thích toàn bộ quá trình
├── index.html             <- bản Web chạy trên GitHub Pages
├── assets/
│   ├── md5.js             <- thuật toán MD5 tự viết bằng JavaScript
│   ├── app.js             <- nghiệp vụ Web: đăng ký/đăng nhập/database localStorage
│   └── style.css          <- giao diện bản Web
├── chay_coffe.bat         <- Windows: bấm đúp để chạy ứng dụng Python
├── schema.sql             <- cấu trúc bảng database (tham khảo)
├── .gitignore             <- chặn không đẩy file .db lên GitHub
├── coffe/                 <- mã nguồn ứng dụng
│   ├── __init__.py
│   ├── __main__.py        <- điểm vào: python -m coffe
│   ├── security.py        <- MD5, sinh salt, băm & kiểm tra mật khẩu
│   ├── database.py        <- tầng SQLite: tạo bảng, thêm/đọc/cập nhật user
│   ├── service.py         <- nghiệp vụ: đăng ký / đăng nhập / đổi mật khẩu
│   └── cli.py             <- giao diện menu dòng lệnh
├── tests/
│   └── test_coffe.py      <- 15 kiểm thử tự động (unittest)
└── data/
    └── coffe.db           <- database SQLite, tự tạo khi chạy lần đầu
                              (không đẩy lên GitHub, xem .gitignore)
```

Ba tầng tách bạch: `security.py` chỉ biết băm, `database.py` chỉ biết lưu
trữ, `service.py` nối hai tầng lại thành nghiệp vụ đăng ký/đăng nhập.
Nhờ vậy mỗi phần kiểm thử độc lập được.

## 3. Cách chạy

### Chạy trên Web (dễ nhất, không cài đặt)

Mở **https://7d-tfrealc.github.io/md5_encryption/** trên bất kỳ trình duyệt
nào (máy tính hay điện thoại đều được) và dùng ngay các tab Đăng ký /
Đăng nhập / Đổi mật khẩu / Database / Demo MD5. Trang được xuất bản bằng
GitHub Pages từ chính repo này (nhánh `main`, thư mục gốc). Lưu ý: database
của bản Web nằm trong `localStorage` của trình duyệt bạn đang dùng, nên tài
khoản đăng ký trên máy này sẽ không đăng nhập được trên máy khác — muốn
database dùng chung cho mọi người thì cần một máy chủ backend thật (như bản
Python + SQLite trong repo, triển khai lên một dịch vụ hosting).

### Chạy bản Python trên máy của bạn

Yêu cầu duy nhất: **Python 3.10 trở lên**. Không cần `pip install` gì cả.

### Windows (cách dễ nhất)

Bấm đúp file **`chay_coffe.bat`** trong thư mục dự án. File này tự tìm
Python (`py` hoặc `python`), chuyển vào đúng thư mục dự án và mở ứng dụng.
Cửa sổ đen hiện ra chính là ứng dụng — đóng cửa sổ là thoát chương trình.

### Chạy bằng terminal (mọi hệ điều hành)

```bash
# 1. Tải code về (hoặc giải nén bản zip) rồi vào thư mục dự án
git clone https://github.com/7D-tfRealC/md5_encryption.git
cd md5_encryption

# 2. Mở ứng dụng (menu tương tác)
python -m coffe          # Windows có thể dùng: py -m coffe

# 3. Hoặc demo băm nhanh một chuỗi, không cần vào menu
python -m coffe demo 123456
```

Kết quả của lệnh demo:

```text
Chuoi goc : '123456'
MD5       : e10adc3949ba59abbe56e057f20f883e
Do dai    : 32 ky tu hex = 128 bit
```

> Giao diện menu dùng tiếng Việt không dấu để hiển thị ổn định trên mọi
> console Windows; toàn bộ giải thích có dấu nằm trong README này và trong
> chú thích của mã nguồn.

Lần chạy đầu tiên, chương trình tự tạo database tại `data/coffe.db`.
Muốn dùng file database khác: `python -m coffe --db duong/dan/khac.db`.

## 4. MD5 là gì, hoạt động ra sao

MD5 (Message-Digest Algorithm 5, ra đời năm 1991) là hàm băm nhận đầu vào
dài tùy ý và cho ra đầu ra **cố định 128 bit**. Biểu diễn dạng hex (mỗi ký
tự hex chứa 4 bit) ta được **32 ký tự** chỉ gồm `0-9` và `a-f`.

Ba tính chất làm nên một hàm băm:

1. **Một chiều** — từ hash không suy ngược được dữ liệu gốc. Đây là điểm
   khác căn bản với mã hóa: mã hóa có khóa để giải mã, băm thì không có
   đường quay lại. Hệ thống đăng nhập *không cần* biết mật khẩu gốc của
   bạn; nó chỉ cần kiểm tra mật khẩu bạn nhập có cho ra đúng hash đã lưu
   hay không.
2. **Xác định (deterministic)** — cùng một đầu vào luôn cho cùng một hash,
   ở mọi máy, mọi thời điểm. Nhờ vậy việc băm lại để so sánh mới khả thi.
3. **Hiệu ứng thác lũ (avalanche)** — đổi 1 ký tự đầu vào, hash thay đổi
   gần như hoàn toàn, không đoán được quan hệ giữa hai hash:

```text
MD5("coffe123") = 0823c3d9d5d9407f9f42befb92f4f486
MD5("coffe124") = bbdf69f6b2d3f241636905c76feb53bd   (khác hẳn, không suy ra được từ dòng trên)
```

Một số giá trị MD5 chuẩn để đối chiếu (kiểm chứng được bằng bất kỳ công cụ
MD5 nào):

| Chuỗi gốc | MD5 |
|---|---|
| *(chuỗi rỗng)* | `d41d8cd98f00b204e9800998ecf8427e` |
| `123456` | `e10adc3949ba59abbe56e057f20f883e` |
| `password` | `5f4dcc3b5aa765d61d8327deb882cf99` |
| `coffe123` | `0823c3d9d5d9407f9f42befb92f4f486` |

Trong Python, toàn bộ việc băm chỉ gói trong một dòng
(`coffe/security.py`):

```python
import hashlib

def md5_hash(text: str) -> str:
    return hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()
```

Ba bước nhỏ trong dòng đó:

1. `text.encode("utf-8")` — MD5 làm việc trên **bytes**, nên chuỗi phải
   được mã hóa thành bytes trước. Chọn UTF-8 để mật khẩu có dấu tiếng Việt
   cũng băm đúng và nhất quán.
2. `hashlib.md5(...)` — đưa bytes qua thuật toán MD5, thu được 128 bit băm.
   Tham số `usedforsecurity=False` khai báo rõ đây là bản demo học tập,
   đồng thời giúp chương trình chạy được trên hệ thống bật chế độ FIPS
   (nơi MD5 bị cấm dùng cho mục đích bảo mật).
3. `.hexdigest()` — biểu diễn 128 bit dưới dạng 32 ký tự hex để lưu trữ
   và hiển thị cho dễ.

## 5. Toàn bộ quá trình băm mật khẩu trong coffe

Nếu chỉ lưu `MD5(mật_khẩu)` thuần túy, hai người dùng đặt cùng mật khẩu sẽ
có cùng một hash, và kẻ tấn công chỉ cần tra hash trong **rainbow table**
(bảng tra cứu dựng sẵn hàng tỉ cặp mật khẩu–hash) là biết ngay mật khẩu
của mọi tài khoản yếu. Vì vậy `coffe` trộn thêm **salt**: một chuỗi ngẫu
nhiên riêng cho từng người dùng.

Công thức lưu trữ của dự án:

```text
salt          = secrets.token_hex(16)        # 32 ký tự hex ngẫu nhiên
password_hash = MD5(salt + ":" + mật_khẩu)  # 32 ký tự hex
database lưu: username, salt, password_hash  # KHÔNG lưu mật khẩu gốc
```

Salt không phải bí mật — nó nằm công khai cạnh hash trong database. Vai trò
của salt là làm cho mỗi hash trở nên *duy nhất*, buộc kẻ tấn công phải dò
từng tài khoản một thay vì tra bảng dựng sẵn. Dấu `:` ngăn cách giúp tránh
nhập nhằng giữa phần salt và phần mật khẩu.

### 5.1. Khi đăng ký (`service.register`)

```text
Người dùng nhập username + mật khẩu (ẩn khi gõ bằng getpass)
        │
        ▼
Kiểm tra: username 3–30 ký tự hợp lệ, mật khẩu ≥ 6 ký tự
        │
        ▼
Sinh salt ngẫu nhiên bằng secrets.token_hex(16)
        │
        ▼
Tính password_hash = MD5("salt:mật_khẩu")
        │
        ▼
INSERT vào database: (username, password_hash, salt)
        │
        ▼
Mật khẩu gốc bị bỏ đi — không ghi xuống đĩa, không ghi log
```

### 5.2. Khi đăng nhập (`service.login`)

```text
Người dùng nhập username + mật khẩu
        │
        ▼
SELECT salt, password_hash FROM users WHERE username = ?
        │
        ▼
Tính lại: MD5("salt_trong_DB:mật_khẩu_vừa_nhập")
        │
        ▼
So sánh với password_hash trong DB bằng hmac.compare_digest
        ├── Bằng nhau  → đăng nhập thành công
        └── Khác nhau  → "Tên đăng nhập hoặc mật khẩu không đúng."
```

Hai chi tiết đáng chú ý:

- **`hmac.compare_digest`** so sánh theo thời gian hằng số, tránh rò rỉ
  thông tin qua việc đo thời gian so sánh (timing attack) như khi dùng
  toán tử `==` thông thường.
- **Thông báo lỗi dùng chung một câu** cho cả trường hợp "không có tài
  khoản" lẫn "sai mật khẩu", để kẻ tấn công không dò được username nào
  đang tồn tại trong hệ thống.

### 5.3. Khi đổi mật khẩu (`service.change_password`)

Chương trình xác thực mật khẩu cũ theo đúng quy trình đăng nhập, rồi sinh
**salt mới hoàn toàn** và lưu hash mới. Nhờ vậy hash sau khi đổi không liên
quan gì tới hash trước đó, kể cả khi mật khẩu mới tình cờ trùng mật khẩu cũ.

## 6. Thiết kế database

Database là **SQLite** (`data/coffe.db`) — một file duy nhất, nằm sẵn trong
thư viện chuẩn của Python, không cần cài máy chủ như MySQL/XAMPP nên tải
code về là chạy được ngay. Chỉ cần một bảng:

```sql
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,   -- tên đăng nhập, không trùng
    password_hash TEXT    NOT NULL,          -- MD5("salt:mật_khẩu"), 32 ký tự hex
    salt          TEXT    NOT NULL,          -- salt riêng của user, 32 ký tự hex
    created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);
```

Quyết định thiết kế:

- **Không có cột mật khẩu gốc** — đây là nguyên tắc quan trọng nhất. Kể cả
  khi database bị lộ, thứ kẻ tấn công lấy được chỉ là salt + hash.
- **`username UNIQUE`** — database tự chặn trùng tên đăng nhập ở tầng thấp
  nhất; ứng dụng bắt lỗi này và báo lại thân thiện.
- **Salt tách thành cột riêng** thay vì ghép vào hash, để đọc dữ liệu và
  giảng giải cho rõ ràng.
- Mọi truy vấn đều dùng **tham số hóa** (`WHERE username = ?`) thay vì nối
  chuỗi, nên không bị tấn công SQL injection.
- File `data/coffe.db` bị chặn bởi `.gitignore`: **không bao giờ đẩy
  database chứa hash của người dùng thật lên GitHub**.

## 7. Ví dụ thực tế từng bước

Giả sử đăng ký tài khoản `dat` với mật khẩu `coffe123`. Chương trình sinh
salt ngẫu nhiên, ví dụ `0123456789abcdef0123456789abcdef` (mỗi lần đăng ký
salt sẽ khác nhau). Quá trình băm diễn ra như sau:

```text
Chuỗi đem băm : "0123456789abcdef0123456789abcdef:coffe123"
Encode UTF-8  : 41 byte
MD5           : 56ed07eaf47d50a14d13b6366f451ac2
```

Bản ghi lưu trong database:

| id | username | salt | password_hash |
|---|---|---|---|
| 1 | dat | `0123456789abcdef0123456789abcdef` | `56ed07eaf47d50a14d13b6366f451ac2` |

So sánh với cách lưu MD5 thuần túy không salt: `MD5("coffe123")` =
`0823c3d9d5d9407f9f42befb92f4f486` — giá trị này tra rainbow table là ra
ngay mật khẩu, và mọi người dùng đặt mật khẩu `coffe123` đều lộ cùng lúc.
Có salt, hash trong database là duy nhất cho riêng tài khoản `dat`.

Khi `dat` đăng nhập và nhập `coffe123`, chương trình lấy salt trong
database, băm lại `"0123...cdef:coffe123"` được đúng
`56ed07eaf47d50a14d13b6366f451ac2`, trùng với hash đã lưu → đăng nhập thành
công. Nhập sai dù chỉ một ký tự, hash tính lại sẽ khác hẳn → bị từ chối.

Phiên làm việc mẫu trong ứng dụng:

```text
Database: .../md5_encryption/data/coffe.db

====================================================
  COFFE - Demo bam mat khau bang MD5 (Python + SQLite)
====================================================
  1. Dang ky tai khoan
  2. Dang nhap
  3. Doi mat khau
  4. Xem database (chi thay hash, khong thay mat khau goc)
  5. Demo bam MD5 mot chuoi bat ky
  0. Thoat
----------------------------------------------------
Chon chuc nang (0-5): 1
Ten dang nhap: dat
Mat khau:            <- gõ vào không hiện ký tự
Nhap lai mat khau:
[OK] Dang ky thanh cong cho 'dat'.
     Salt luu trong DB : 9f2c... (32 ky tu hex ngau nhien)
     Hash MD5 luu trong DB: 4be1... (32 ky tu hex)
     (Mat khau goc khong duoc luu o bat ky dau.)
```

## 8. Kiểm thử

Dự án có **15 kiểm thử tự động** trong `tests/test_coffe.py`, chỉ dùng
`unittest` của thư viện chuẩn. Chạy bằng:

```bash
python -m unittest discover -s tests -v
```

Các nhóm kiểm thử bao phủ:

- **Giá trị MD5 chuẩn** — chuỗi rỗng, `123456`, `password` cho đúng hash
  đã biết; đầu ra luôn là 32 ký tự hex; đổi 1 ký tự thì hash đổi hẳn.
- **Salt** — luôn là 32 ký tự hex, sinh 50 lần không trùng; cùng mật khẩu
  nhưng khác salt thì hash khác nhau; `verify_password` chấp nhận đúng
  mật khẩu và từ chối mật khẩu sai/salt sai.
- **Đăng ký / đăng nhập** — database lưu hash chứ không lưu mật khẩu gốc;
  hai người dùng cùng mật khẩu có hash khác nhau; đăng nhập đúng/sai/không
  tồn tại; trùng username bị từ chối; dữ liệu không hợp lệ bị chặn.
- **Đổi mật khẩu** — salt và hash đều mới, mật khẩu cũ hết hiệu lực, đổi
  mật khẩu bắt buộc biết mật khẩu cũ.

Mỗi kiểm thử dùng một file database tạm riêng (`tempfile`) nên chạy bao
nhiêu lần cũng không đụng vào `data/coffe.db` thật.

## 9. Vì sao MD5 không an toàn cho mật khẩu thật

Salt giúp chống rainbow table, nhưng không cứu được điểm yếu cốt lõi của
MD5: **nó quá nhanh**. MD5 được thiết kế cho việc kiểm tra tính toàn vẹn
dữ liệu, nơi tốc độ là ưu tiên. Khi database bị lộ, kẻ tấn công có cả salt
lẫn hash, và với phần cứng hiện đại họ thử được **hàng tỉ mật khẩu ứng
viên mỗi giây** cho từng tài khoản — mật khẩu ngắn hoặc phổ biến sẽ bị dò
ra rất nhanh bằng brute-force và từ điển. Ngoài ra MD5 đã bị phá về mặt
va chạm (hai dữ liệu khác nhau cho cùng một hash) từ năm 2004.

Hàm băm mật khẩu hiện đại cố tình làm **chậm và tốn tài nguyên** để việc dò
hàng loạt trở nên đắt đỏ. Khi làm sản phẩm thật, hãy thay MD5 bằng một
trong các lựa chọn sau (thứ tự ưu tiên giảm dần): **Argon2id**, **bcrypt**,
**scrypt**, **PBKDF2**. Ngay trong thư viện chuẩn của Python đã có sẵn
PBKDF2, ví dụ minh họa cách thay thế:

```python
import hashlib, os

salt = os.urandom(16)
password_hash = hashlib.pbkdf2_hmac(
    "sha256", password.encode("utf-8"), salt, iterations=600_000
)
```

Cấu trúc ứng dụng `coffe` đã tách riêng tầng `security.py` nên việc thay
MD5 bằng PBKDF2/Argon2 chỉ cần sửa trong một file, phần database và nghiệp
vụ giữ nguyên.

## 10. Quá trình thực hiện dự án này

Dự án được thực hiện theo các bước sau:

1. **Xác định yêu cầu**: tạo repo GitHub `md5_encryption`, viết ứng dụng
   Python tên `coffe` minh họa băm mật khẩu bằng MD5, có database phù hợp,
   có kiểm thử, và README giải thích toàn bộ quá trình.
2. **Chọn công nghệ**: Python thuần + thư viện chuẩn để chạy được ngay
   không cần cài đặt; SQLite làm database vì là một file duy nhất, không
   cần máy chủ; SQL viết tay, không ORM.
3. **Thiết kế database**: một bảng `users` gồm username, salt,
   password_hash và mốc thời gian; nguyên tắc không lưu mật khẩu gốc;
   chặn file database khỏi Git bằng `.gitignore`.
4. **Viết tầng băm** (`security.py`): hàm `md5_hash` cốt lõi, sinh salt
   bằng `secrets`, băm theo công thức `MD5("salt:mật_khẩu")`, kiểm tra
   bằng `hmac.compare_digest`.
5. **Viết tầng database** (`database.py`): tạo bảng an toàn khi chạy lại,
   thêm/đọc/cập nhật người dùng bằng truy vấn tham số hóa chống SQL
   injection.
6. **Viết tầng nghiệp vụ** (`service.py`): đăng ký, đăng nhập, đổi mật
   khẩu, kiểm tra hợp lệ dữ liệu, thông báo lỗi không lộ thông tin.
7. **Viết giao diện** (`cli.py` + `chay_coffe.bat`): menu tương tác, nhập
   mật khẩu ẩn bằng `getpass`, lệnh `demo` băm nhanh một chuỗi, file
   bấm-đúp cho Windows.
8. **Kiểm thử**: viết 15 test tự động bao phủ giá trị MD5 chuẩn, salt,
   đăng ký/đăng nhập/đổi mật khẩu; chạy toàn bộ test và chạy thử ứng dụng
   thật (đăng ký, đăng nhập đúng/sai, xem database) trước khi đẩy code.
9. **Đẩy lên GitHub**: tạo repo `md5_encryption` kèm README này, push toàn
   bộ mã nguồn và kiểm tra lại nội dung trên GitHub sau khi push.
10. **Build bản Web chạy ngay trên link**: viết lại giao diện bằng
    HTML/CSS/JavaScript thuần (`index.html`, `assets/`), tự viết thuật toán
    MD5 trong `assets/md5.js` và đối chiếu với `hashlib.md5` của Python ở
    12 trường hợp (gồm chuỗi rỗng, tiếng Việt có dấu, chuỗi dài và các độ
    dài biên của thuật toán đệm) — khớp toàn bộ. Database bản Web dùng
    `localStorage` của trình duyệt với cùng cấu trúc bản ghi
    (username, salt, password_hash). Sau đó bật GitHub Pages để ai mở link
    https://7d-tfrealc.github.io/md5_encryption/ cũng chạy thử được ngay
    mà không cần tải code về máy.

## 11. Câu hỏi thường gặp

**Có giải mã ngược hash MD5 ra mật khẩu được không?**
Không có cách "giải mã" trực tiếp vì MD5 là hàm một chiều. Cách duy nhất
là *đoán* mật khẩu, băm thử và so sánh — đó chính là tấn công brute-force/
từ điển/rainbow table, và cũng là lý do MD5 quá nhanh nên nguy hiểm.

**Quên mật khẩu thì lấy lại thế nào?**
Không lấy lại được, vì hệ thống không lưu mật khẩu gốc. Cách xử lý đúng là
*đặt lại* mật khẩu mới (qua email xác thực chẳng hạn), tức ghi đè salt +
hash mới — giống chức năng đổi mật khẩu nhưng bỏ qua bước xác thực cũ.

**Salt có cần giữ bí mật không?**
Không. Salt lưu công khai cạnh hash. Nhiệm vụ của nó là làm mỗi hash duy
nhất để chống bảng tra dựng sẵn, không phải làm khóa bí mật.

**Hai người dùng cùng mật khẩu có bị lộ là giống nhau không?**
Không, vì salt của mỗi người khác nhau nên hash trong database khác nhau
hoàn toàn (đã có kiểm thử chứng minh điều này).

**Vì sao không dùng SHA-256 thay MD5 cho an toàn hơn?**
SHA-256 mạnh hơn MD5 về va chạm nhưng vẫn là hàm băm *nhanh* thiết kế cho
dữ liệu, nên vẫn không phù hợp để lưu mật khẩu. Vấn đề không nằm ở độ dài
hash mà ở tốc độ dò; hãy dùng Argon2id/bcrypt/scrypt/PBKDF2 như mục 9.

---

*Dự án học tập — mã nguồn Python thuần, không phụ thuộc thư viện ngoài.*
