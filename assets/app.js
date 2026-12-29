/*
 * coffe - bản Web: đăng ký / đăng nhập / đổi mật khẩu / xem database / demo MD5.
 *
 * Cùng quy trình với bản Python trong repo:
 *   salt          = chuỗi hex ngẫu nhiên 32 ký tự (crypto.getRandomValues)
 *   password_hash = MD5("salt:mật_khẩu")
 *   database chỉ lưu username + salt + password_hash, không lưu mật khẩu gốc.
 *
 * Trên bản Web, "database" là localStorage của trình duyệt đang dùng
 * (mỗi trình duyệt/máy có dữ liệu riêng). Bản Python dùng SQLite thật.
 */
(function () {
  "use strict";

  var STORAGE_KEY = "coffe_users_v1";
  var SESSION_KEY = "coffe_current_user";
  var USERNAME_PATTERN = /^[A-Za-z0-9_.\-]{3,30}$/;
  var MIN_PASSWORD_LENGTH = 6;

  /* ---------------- Tầng băm (tương ứng coffe/security.py) ---------------- */

  function generateSalt() {
    var bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.prototype.map
      .call(bytes, function (b) { return ("0" + b.toString(16)).slice(-2); })
      .join("");
  }

  function hashPassword(password, salt) {
    return window.coffeMd5.md5Hex(salt + ":" + password);
  }

  function verifyPassword(password, salt, expectedHash) {
    var actual = hashPassword(password, salt);
    if (actual.length !== expectedHash.length) return false;
    var diff = 0;
    for (var i = 0; i < actual.length; i++) {
      diff |= actual.charCodeAt(i) ^ expectedHash.charCodeAt(i);
    }
    return diff === 0;
  }

  /* ---------------- Tầng database (tương ứng coffe/database.py) ---------------- */

  function loadUsers() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY)) || [];
    } catch (e) {
      return [];
    }
  }

  function saveUsers(users) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(users));
  }

  function findUser(username) {
    return loadUsers().filter(function (u) { return u.username === username; })[0] || null;
  }

  /* ---------------- Tầng nghiệp vụ (tương ứng coffe/service.py) ---------------- */

  function validateUsername(username) {
    username = username.trim();
    if (!USERNAME_PATTERN.test(username)) {
      throw new Error("Tên đăng nhập phải dài 3–30 ký tự, chỉ gồm chữ, số, dấu gạch dưới, dấu chấm hoặc dấu gạch ngang.");
    }
    return username;
  }

  function validatePassword(password) {
    if (password.length < MIN_PASSWORD_LENGTH) {
      throw new Error("Mật khẩu phải dài ít nhất " + MIN_PASSWORD_LENGTH + " ký tự.");
    }
  }

  function register(username, password) {
    username = validateUsername(username);
    validatePassword(password);
    if (findUser(username)) {
      throw new Error("Tên đăng nhập '" + username + "' đã tồn tại, hãy chọn tên khác.");
    }
    var salt = generateSalt();
    var now = new Date().toISOString();
    var users = loadUsers();
    var user = {
      id: users.length ? Math.max.apply(null, users.map(function (u) { return u.id; })) + 1 : 1,
      username: username,
      password_hash: hashPassword(password, salt),
      salt: salt,
      created_at: now,
      updated_at: now
    };
    users.push(user);
    saveUsers(users);
    return user;
  }

  function login(username, password) {
    var user = findUser(username.trim());
    if (!user || !verifyPassword(password, user.salt, user.password_hash)) {
      throw new Error("Tên đăng nhập hoặc mật khẩu không đúng.");
    }
    return user;
  }

  function changePassword(username, oldPassword, newPassword) {
    var user = login(username, oldPassword);
    validatePassword(newPassword);
    var newSalt = generateSalt();
    var users = loadUsers().map(function (u) {
      if (u.username !== user.username) return u;
      u.salt = newSalt;
      u.password_hash = hashPassword(newPassword, newSalt);
      u.updated_at = new Date().toISOString();
      return u;
    });
    saveUsers(users);
    return findUser(user.username);
  }

  /* ---------------- Giao diện ---------------- */

  function $(selector) { return document.querySelector(selector); }

  function showMessage(text, type) {
    var box = $("#message");
    box.textContent = text;
    box.className = "message " + type;
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideMessage() {
    $("#message").className = "message hidden";
  }

  function escapeHtml(text) {
    return String(text).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function userResultHtml(title, user) {
    return (
      "<h3>" + escapeHtml(title) + "</h3><dl>" +
      "<div><dt>Username</dt><dd class='mono'>" + escapeHtml(user.username) + "</dd></div>" +
      "<div><dt>Salt đã lưu trong database</dt><dd class='mono'>" + user.salt + "</dd></div>" +
      "<div><dt>Password hash = MD5(\"salt:mật_khẩu\")</dt><dd class='hash-big'>" + user.password_hash + "</dd></div>" +
      "<div><dt>Mật khẩu gốc</dt><dd>Không được lưu ở bất kỳ đâu.</dd></div>" +
      "</dl>"
    );
  }

  function renderUsers() {
    var users = loadUsers();
    $("#db-count").textContent = users.length;
    $("#users-empty").style.display = users.length ? "none" : "block";
    $("#users-body").innerHTML = users.map(function (u) {
      return "<tr><td>" + u.id + "</td><td>" + escapeHtml(u.username) + "</td>" +
        "<td class='mono'>" + u.salt + "</td>" +
        "<td class='mono'>" + u.password_hash + "</td>" +
        "<td>" + escapeHtml(new Date(u.created_at).toLocaleString("vi-VN")) + "</td></tr>";
    }).join("");
  }

  function renderSession() {
    var current = sessionStorage.getItem(SESSION_KEY);
    $("#session-chip").classList.toggle("hidden", !current);
    if (current) $("#session-user").textContent = current;
  }

  function setSession(username) {
    if (username) sessionStorage.setItem(SESSION_KEY, username);
    else sessionStorage.removeItem(SESSION_KEY);
    renderSession();
  }

  // Chuyển tab
  document.querySelectorAll(".tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".tab").forEach(function (t) { t.classList.remove("active"); });
      document.querySelectorAll(".panel").forEach(function (p) { p.classList.remove("active"); });
      tab.classList.add("active");
      $("#panel-" + tab.dataset.tab).classList.add("active");
      hideMessage();
      if (tab.dataset.tab === "database") renderUsers();
    });
  });

  function switchTab(name) {
    document.querySelector('.tab[data-tab="' + name + '"]').click();
  }

  // Đăng ký
  $("#register-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var form = event.target;
    try {
      if (form.password.value !== form.confirm.value) {
        throw new Error("Hai lần nhập mật khẩu không giống nhau.");
      }
      var user = register(form.username.value, form.password.value);
      var result = $("#register-result");
      result.innerHTML = userResultHtml("Đăng ký thành công — đây là dữ liệu vừa lưu vào database:", user);
      result.classList.remove("hidden");
      showMessage("Đăng ký thành công cho '" + user.username + "'. Sang tab Database để xem bản ghi, hoặc tab Đăng nhập để thử đăng nhập.", "success");
      form.reset();
      renderUsers();
    } catch (err) {
      showMessage(err.message, "error");
    }
  });

  // Đăng nhập
  $("#login-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var form = event.target;
    try {
      var user = login(form.username.value, form.password.value);
      setSession(user.username);
      var result = $("#login-result");
      result.innerHTML =
        "<h3>Đăng nhập thành công</h3><dl>" +
        "<div><dt>Quá trình kiểm tra</dt><dd class='mono'>MD5(\"" + user.salt + ":••••••\") = " + user.password_hash + "</dd></div>" +
        "<div><dt>Kết quả</dt><dd>Hash tính lại trùng với hash trong database nên mật khẩu đúng. Hệ thống không hề biết mật khẩu gốc của bạn.</dd></div>" +
        "</dl>";
      result.classList.remove("hidden");
      showMessage("Xin chào " + user.username + "! Đăng nhập thành công.", "success");
      form.reset();
    } catch (err) {
      $("#login-result").classList.add("hidden");
      showMessage(err.message, "error");
    }
  });

  // Đổi mật khẩu
  $("#change-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var form = event.target;
    try {
      if (form.newPassword.value !== form.confirm.value) {
        throw new Error("Hai lần nhập mật khẩu mới không giống nhau.");
      }
      var user = changePassword(form.username.value, form.oldPassword.value, form.newPassword.value);
      var result = $("#change-result");
      result.innerHTML = userResultHtml("Đã đổi mật khẩu — salt và hash mới trong database:", user);
      result.classList.remove("hidden");
      showMessage("Đã đổi mật khẩu cho '" + user.username + "'. Mật khẩu cũ không còn dùng được nữa.", "success");
      form.reset();
      renderUsers();
    } catch (err) {
      showMessage(err.message, "error");
    }
  });

  // Xóa dữ liệu demo
  $("#clear-db-btn").addEventListener("click", function () {
    if (!loadUsers().length) {
      showMessage("Database đang trống, không có gì để xóa.", "error");
      return;
    }
    if (window.confirm("Xóa toàn bộ tài khoản demo trong trình duyệt này?")) {
      localStorage.removeItem(STORAGE_KEY);
      setSession(null);
      renderUsers();
      showMessage("Đã xóa toàn bộ dữ liệu demo.", "success");
    }
  });

  // Đăng xuất
  $("#logout-btn").addEventListener("click", function () {
    setSession(null);
    showMessage("Đã đăng xuất.", "success");
    switchTab("login");
  });

  // Demo MD5
  function runDemo(text) {
    var digest = window.coffeMd5.md5Hex(text);
    $("#demo-result").innerHTML =
      "<h3>Kết quả</h3><dl>" +
      "<div><dt>Chuỗi gốc</dt><dd class='mono'>" + escapeHtml(JSON.stringify(text)) + "</dd></div>" +
      "<div><dt>MD5</dt><dd class='hash-big'>" + digest + "</dd></div>" +
      "<div><dt>Độ dài</dt><dd>" + digest.length + " ký tự hex = 128 bit</dd></div>" +
      "</dl>";
  }

  $("#demo-form").addEventListener("submit", function (event) {
    event.preventDefault();
    runDemo(event.target.text.value);
  });
  $("#demo-form").text.addEventListener("input", function (event) {
    runDemo(event.target.value);
  });

  renderUsers();
  renderSession();
  runDemo("123456");
})();
