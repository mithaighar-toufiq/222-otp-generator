"use strict";
/* Project 222 - OTP Generator (HOTP RFC 4226 / TOTP RFC 6238)
   Real HMAC-SHA1 via WebCrypto. No network calls. Secret never stored. */

var B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
var RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // ASCII 12345678901234567890

function base32Decode(input) {
  if (typeof input !== "string") throw new Error("Secret must be text.");
  var clean = input.toUpperCase().replace(/[\s-]/g, "").replace(/=+$/, "");
  if (!clean) throw new Error("Secret is empty. Type a Base32 secret or generate one.");
  var rem = clean.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw new Error("Invalid Base32 length (" + clean.length + " characters). Check for a missing or extra character.");
  }
  var bits = 0, value = 0, out = [];
  for (var i = 0; i < clean.length; i++) {
    var idx = B32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error("Invalid Base32 character \"" + clean[i] + "\" at position " + (i + 1) + ". Only A-Z and 2-7 are allowed (0, 1, 8, 9 are not Base32).");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (!out.length) throw new Error("Secret decoded to zero bytes.");
  return new Uint8Array(out);
}

function base32Encode(bytes) {
  var bits = 0, value = 0, out = "";
  for (var i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  while (out.length % 8 !== 0) out += "=";
  return out;
}

function getSubtle() {
  if (typeof window !== "undefined" && window.crypto && window.crypto.subtle) return window.crypto.subtle;
  if (typeof crypto !== "undefined" && crypto.subtle) return crypto.subtle;
  return null;
}

function counterToBytes(counter) {
  var n;
  try { n = BigInt(counter); } catch (e) { throw new Error("Counter must be a whole number."); }
  if (n < 0n) throw new Error("Counter cannot be negative.");
  var buf = new Uint8Array(8);
  for (var i = 7; i >= 0; i--) { buf[i] = Number(n & 0xffn); n = n >> 8n; }
  if (n > 0n) throw new Error("Counter is too large (over 64 bits).");
  return buf;
}

async function hotp(secretBytes, counter, digits) {
  var subtle = getSubtle();
  if (!subtle) throw new Error("WebCrypto (crypto.subtle) is not available in this browser/context, so HMAC cannot be computed. Open this file in a modern browser over file:// or https.");
  digits = digits || 6;
  if (digits !== 6 && digits !== 8) throw new Error("Digits must be 6 or 8.");
  var key = await subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  var sig = new Uint8Array(await subtle.sign("HMAC", key, counterToBytes(counter)));
  var offset = sig[sig.length - 1] & 0x0f;               // dynamic truncation, RFC 4226 section 5.3
  var binary = ((sig[offset] & 0x7f) << 24) | ((sig[offset + 1] & 0xff) << 16) |
               ((sig[offset + 2] & 0xff) << 8) | (sig[offset + 3] & 0xff);
  var code = String(binary % Math.pow(10, digits));
  while (code.length < digits) code = "0" + code;
  return code;
}

function totpCounter(timeSeconds, period) {
  period = period || 30;
  if (!(period > 0)) throw new Error("Period must be a positive number of seconds.");
  return Math.floor(timeSeconds / period);
}

async function totp(secretBytes, timeSeconds, period, digits) {
  return hotp(secretBytes, totpCounter(timeSeconds, period), digits);
}

function codesEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyTotp(secretBytes, code, timeSeconds, period, digits, windowSteps) {
  windowSteps = (windowSteps === undefined) ? 1 : windowSteps;
  var base = totpCounter(timeSeconds, period);
  for (var d = -windowSteps; d <= windowSteps; d++) {
    if (base + d < 0) continue;
    var expected = await hotp(secretBytes, base + d, digits);
    if (codesEqual(expected, code)) return { ok: true, offset: d };
  }
  return { ok: false, offset: null };
}

async function verifyHotp(secretBytes, code, counter, digits, lookAhead) {
  lookAhead = (lookAhead === undefined) ? 5 : lookAhead;
  for (var d = 0; d <= lookAhead; d++) {
    var expected = await hotp(secretBytes, BigInt(counter) + BigInt(d), digits);
    if (codesEqual(expected, code)) return { ok: true, offset: d };
  }
  return { ok: false, offset: null };
}

function randomSecretBytes(byteLength) {
  byteLength = byteLength || 20; // 160 bits, the RFC test-secret size
  var buf = new Uint8Array(byteLength);
  var c = (typeof window !== "undefined" && window.crypto) ? window.crypto :
          (typeof crypto !== "undefined" ? crypto : null);
  if (!c || !c.getRandomValues) throw new Error("Secure random generator is not available in this browser.");
  c.getRandomValues(buf);
  return buf;
}

/* ---------- UI ---------- */
function $(id) { return document.getElementById(id); }
var state = { mode: "totp", timer: null, lastCounter: null };

function saveSettings() {
  try {
    localStorage.setItem("otp222-settings", JSON.stringify({
      mode: state.mode, digits: $("digitsSel").value, period: $("periodSel").value
    }));
  } catch (e) { /* storage unavailable on some file:// setups; ignore */ }
}
function loadSettings() {
  try {
    var raw = localStorage.getItem("otp222-settings");
    if (!raw) return;
    var s = JSON.parse(raw);
    if (s.digits === "6" || s.digits === "8") $("digitsSel").value = s.digits;
    if (["15", "30", "60"].indexOf(s.period) !== -1) $("periodSel").value = s.period;
    if (s.mode === "hotp" || s.mode === "totp") setMode(s.mode);
  } catch (e) { /* ignore corrupt/unavailable storage */ }
}

function readSecret() {
  var bytes = base32Decode($("secretInput").value);
  $("secretInfo").textContent = "Secret decodes to " + bytes.length + " bytes (" + (bytes.length * 8) + " bits)." +
    (bytes.length < 16 ? " Warning: under 16 bytes is weak; 20 bytes is the usual size." : "");
  return bytes;
}
function showError(msg) { $("errorOut").textContent = msg || ""; }

async function generate() {
  showError("");
  var digits = parseInt($("digitsSel").value, 10);
  try {
    var secret = readSecret();
    if (state.mode === "totp") {
      var period = parseInt($("periodSel").value, 10);
      var now = Date.now() / 1000;
      var counter = totpCounter(now, period);
      $("codeOut").textContent = await hotp(secret, counter, digits);
      $("codeLabel").textContent = "Current TOTP code";
      var remain = period - Math.floor(now % period);
      $("countdownOut").textContent = String(remain);
      $("barFill").style.width = (remain / period * 100) + "%";
      var ring = $("ringFg");
      ring.style.strokeDashoffset = String(213.6 * (1 - remain / period));
      $("codeMeta").textContent = "Time step counter " + counter + ", period " + period + "s, " + digits + " digits. Refreshes automatically.";
      $("nextCodeOut").textContent = "Next code (step " + (counter + 1) + "): " + await hotp(secret, counter + 1, digits);
      state.lastCounter = counter;
    } else {
      var rawCounter = $("counterInput").value.trim();
      if (!/^\d+$/.test(rawCounter)) throw new Error("Counter must be a whole number, 0 or more.");
      var c = BigInt(rawCounter);
      $("codeOut").textContent = await hotp(secret, c, digits);
      $("codeLabel").textContent = "HOTP code for counter " + c.toString();
      $("codeMeta").textContent = "Counter-based: this code stays the same until you advance the counter. A real server rejects reuse of the same counter.";
      $("nextCodeOut").textContent = "Next code (counter " + (c + 1n).toString() + "): " + await hotp(secret, c + 1n, digits);
      state.lastCounter = c;
    }
  } catch (err) {
    $("codeOut").textContent = digits === 8 ? "--------" : "------";
    showError(err.message);
  }
}

function setMode(mode) {
  state.mode = mode;
  $("modeTotpBtn").classList.toggle("active", mode === "totp");
  $("modeHotpBtn").classList.toggle("active", mode === "hotp");
  $("periodWrap").hidden = mode !== "totp";
  $("counterWrap").hidden = mode !== "hotp";
  $("ringWrap").hidden = mode !== "totp";
  $("barWrap").hidden = mode !== "totp";
  $("nextCounterBtn").hidden = mode !== "hotp";
  $("verifyHint").textContent = mode === "totp"
    ? "TOTP verification accepts the previous, current and next time step (window of 1) to allow for clock drift, like real servers do."
    : "HOTP verification checks the current counter and the next 5 counters (look-ahead), because a user may generate codes without using them. On success a real server moves its stored counter past the matched value.";
  saveSettings();
  generate();
}

async function runVectors() {
  var out = $("vectorsOut");
  out.textContent = "";
  var secret = base32Decode(RFC_SECRET_B32);
  var rows = [
    ["HOTP counter 0, 6 digits", await hotp(secret, 0, 6), "755224"],
    ["HOTP counter 1, 6 digits", await hotp(secret, 1, 6), "287082"],
    ["HOTP counter 2, 6 digits", await hotp(secret, 2, 6), "359152"],
    ["HOTP counter 9, 6 digits", await hotp(secret, 9, 6), "520489"],
    ["TOTP T=59s, period 30, 8 digits", await totp(secret, 59, 30, 8), "94287082"],
    ["TOTP T=1111111109s, period 30, 8 digits", await totp(secret, 1111111109, 30, 8), "07081804"],
    ["TOTP T=1234567890s, period 30, 8 digits", await totp(secret, 1234567890, 30, 8), "89005924"]
  ];
  var table = document.createElement("table");
  var head = document.createElement("tr");
  ["Test", "This page", "RFC expected", "Result"].forEach(function (t) {
    var th = document.createElement("th"); th.textContent = t; head.appendChild(th);
  });
  table.appendChild(head);
  rows.forEach(function (r) {
    var tr = document.createElement("tr");
    r.forEach(function (cell) { var td = document.createElement("td"); td.textContent = cell; tr.appendChild(td); });
    var td = document.createElement("td");
    td.textContent = r[1] === r[2] ? "PASS" : "FAIL";
    td.className = r[1] === r[2] ? "pass" : "fail";
    tr.appendChild(td);
    table.appendChild(tr);
  });
  out.appendChild(table);
}

function init() {
  if (!getSubtle()) {
    var w = $("cryptoWarn");
    w.hidden = false;
    w.textContent = "WebCrypto (crypto.subtle) is not available here, so codes cannot be computed. Open this file in a current Chrome, Edge, Firefox or Safari. No fake codes will be shown.";
  }
  $("genSecretBtn").addEventListener("click", function () {
    try {
      var b32 = base32Encode(randomSecretBytes(20)).replace(/=+$/, "");
      $("secretInput").value = b32.replace(/(.{4})/g, "$1 ").trim();
      generate();
    } catch (err) { showError(err.message); }
  });
  $("demoSecretBtn").addEventListener("click", function () { $("secretInput").value = RFC_SECRET_B32; generate(); });
  $("modeTotpBtn").addEventListener("click", function () { setMode("totp"); });
  $("modeHotpBtn").addEventListener("click", function () { setMode("hotp"); });
  $("refreshBtn").addEventListener("click", generate);
  $("nextCounterBtn").addEventListener("click", function () {
    var v = $("counterInput").value.trim();
    if (/^\d+$/.test(v)) $("counterInput").value = (BigInt(v) + 1n).toString();
    generate();
  });
  ["secretInput", "counterInput"].forEach(function (id) { $(id).addEventListener("input", generate); });
  ["digitsSel", "periodSel"].forEach(function (id) {
    $(id).addEventListener("change", function () { saveSettings(); generate(); });
  });
  $("verifyBtn").addEventListener("click", async function () {
    var out = $("verifyOut");
    out.className = "verdict";
    var code = $("verifyInput").value.replace(/\s/g, "");
    var digits = parseInt($("digitsSel").value, 10);
    if (!new RegExp("^\\d{" + digits + "}$").test(code)) {
      out.textContent = "Enter exactly " + digits + " digits to verify.";
      out.classList.add("bad"); return;
    }
    try {
      var secret = readSecret();
      var res = state.mode === "totp"
        ? await verifyTotp(secret, code, Date.now() / 1000, parseInt($("periodSel").value, 10), digits, 1)
        : await verifyHotp(secret, code, $("counterInput").value.trim() || "0", digits, 5);
      if (res.ok) {
        out.textContent = "Accepted. Matched offset " + (res.offset > 0 ? "+" : "") + res.offset +
          (state.mode === "totp" ? " time step(s) from now." : " counter(s) ahead.");
        out.classList.add("ok");
      } else {
        out.textContent = "Rejected. The code does not match this secret in the accepted window.";
        out.classList.add("bad");
      }
    } catch (err) { out.textContent = err.message; out.classList.add("bad"); }
  });
  $("vectorsBtn").addEventListener("click", function () {
    runVectors().catch(function (err) { showError(err.message); });
  });
  loadSettings();
  generate();
  state.timer = setInterval(function () { if (state.mode === "totp") generate(); }, 1000);
}

if (typeof window !== "undefined") {
  window.__otp = {
    base32Decode: base32Decode, base32Encode: base32Encode,
    hotp: hotp, totp: totp, totpCounter: totpCounter,
    verifyTotp: verifyTotp, verifyHotp: verifyHotp, codesEqual: codesEqual,
    randomSecretBytes: randomSecretBytes, RFC_SECRET_B32: RFC_SECRET_B32
  };
}
if (typeof document !== "undefined" && document.getElementById("secretInput")) init();
