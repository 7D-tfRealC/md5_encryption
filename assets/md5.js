/*
 * Thuật toán MD5 tự viết bằng JavaScript thuần (không dùng thư viện).
 *
 * Đầu vào: một chuỗi bất kỳ. Đầu ra: chuỗi hex 32 ký tự (128 bit).
 * Cùng công thức với bản Python trong coffe/security.py:
 *     hashlib.md5(text.encode("utf-8")).hexdigest()
 * nên hash tính trên Web khớp hoàn toàn với hash tính bằng Python.
 *
 * LƯU Ý: MD5 là hàm băm một chiều phục vụ học tập, không còn an toàn
 * để lưu mật khẩu thật. Xem README.md để biết lý do và giải pháp thay thế.
 */
(function (global) {
  "use strict";

  // Số bit dịch trái của mỗi bước trong 4 vòng (mỗi vòng 16 bước).
  var SHIFTS = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];

  // Hằng số K[i] = floor(abs(sin(i + 1)) * 2^32), tính trực tiếp
  // thay vì chép bảng số để tránh gõ sai.
  var K = [];
  for (var i = 0; i < 64; i++) {
    K.push(Math.floor(Math.abs(Math.sin(i + 1)) * Math.pow(2, 32)) >>> 0);
  }

  function leftRotate(x, c) {
    return ((x << c) | (x >>> (32 - c))) >>> 0;
  }

  // Cộng modulo 2^32. Tổng của vài số 32 bit vẫn nằm trong vùng
  // số nguyên an toàn của JavaScript nên >>> 0 là đủ để cắt về 32 bit.
  function add32() {
    var sum = 0;
    for (var j = 0; j < arguments.length; j++) {
      sum += arguments[j] >>> 0;
    }
    return sum >>> 0;
  }

  function md5Hex(text) {
    // Bước 1: mã hóa chuỗi thành bytes UTF-8 (giống .encode("utf-8")
    // trong Python) để mật khẩu có dấu tiếng Việt băm đúng.
    var bytes = Array.prototype.slice.call(new TextEncoder().encode(text));
    var originalBitLength = bytes.length * 8;

    // Bước 2: đệm (padding) theo chuẩn MD5: thêm byte 0x80, rồi các
    // byte 0x00 cho tới khi độ dài đồng dư 56 (mod 64), cuối cùng là
    // độ dài gốc (bit) dạng 64 bit little-endian.
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) {
      bytes.push(0x00);
    }
    var low = originalBitLength >>> 0;
    var high = Math.floor(originalBitLength / Math.pow(2, 32)) >>> 0;
    [low, high].forEach(function (word) {
      bytes.push(word & 0xff, (word >>> 8) & 0xff, (word >>> 16) & 0xff, (word >>> 24) & 0xff);
    });

    // Bước 3: khởi tạo 4 thanh ghi 32 bit A, B, C, D theo chuẩn MD5.
    var a0 = 0x67452301;
    var b0 = 0xefcdab89;
    var c0 = 0x98badcfe;
    var d0 = 0x10325476;

    // Bước 4: xử lý từng khối 64 byte (512 bit), mỗi khối 64 bước.
    for (var block = 0; block < bytes.length; block += 64) {
      // Chia khối thành 16 từ 32 bit little-endian.
      var words = [];
      for (var w = 0; w < 16; w++) {
        var offset = block + w * 4;
        words.push(
          (bytes[offset] |
            (bytes[offset + 1] << 8) |
            (bytes[offset + 2] << 16) |
            (bytes[offset + 3] << 24)) >>> 0
        );
      }

      var a = a0, b = b0, c = c0, d = d0;

      for (var step = 0; step < 64; step++) {
        var f, g;
        if (step < 16) {
          // Vòng 1: F = (B AND C) OR ((NOT B) AND D)
          f = (b & c) | (~b & d);
          g = step;
        } else if (step < 32) {
          // Vòng 2: F = (D AND B) OR ((NOT D) AND C)
          f = (d & b) | (~d & c);
          g = (5 * step + 1) % 16;
        } else if (step < 48) {
          // Vòng 3: F = B XOR C XOR D
          f = b ^ c ^ d;
          g = (3 * step + 5) % 16;
        } else {
          // Vòng 4: F = C XOR (B OR (NOT D))
          f = c ^ (b | ~d);
          g = (7 * step) % 16;
        }

        var temp = d;
        d = c;
        c = b;
        b = add32(b, leftRotate(add32(a, f >>> 0, K[step], words[g]), SHIFTS[step]));
        a = temp;
      }

      a0 = add32(a0, a);
      b0 = add32(b0, b);
      c0 = add32(c0, c);
      d0 = add32(d0, d);
    }

    // Bước 5: ghép A, B, C, D (little-endian) thành 32 ký tự hex.
    return [a0, b0, c0, d0]
      .map(function (word) {
        var hex = "";
        for (var byteIndex = 0; byteIndex < 4; byteIndex++) {
          var byte = (word >>> (byteIndex * 8)) & 0xff;
          hex += ("0" + byte.toString(16)).slice(-2);
        }
        return hex;
      })
      .join("");
  }

  global.coffeMd5 = { md5Hex: md5Hex };

  // Cho phép kiểm thử bằng Node.js: const { md5Hex } = require("./md5.js")
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { md5Hex: md5Hex };
  }
})(typeof window !== "undefined" ? window : globalThis);
