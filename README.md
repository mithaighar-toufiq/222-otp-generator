# 222 OTP Generator - Cybersecurity

Real one-time password generation in the browser: HOTP (RFC 4226, counter based) and TOTP (RFC 6238, time based), computed with WebCrypto HMAC-SHA1. Works offline by double-clicking `index.html`. No CDN, no fonts, no images, no network calls.

Built by MITHAIGHAR TOUFIQ

## Features

- Base32 secret input with strict validation (A-Z, 2-7; spaces and hyphens ignored; padding optional), plus a secure random 20-byte secret generator using `crypto.getRandomValues`.
- TOTP mode: 6 or 8 digits, period 15/30/60 seconds, live code with countdown ring and bar, next-code preview, auto-refresh every second.
- HOTP mode: any counter value (64-bit safe via BigInt), next-code preview, advance-counter button.
- Verification panel: TOTP accepts a window of plus/minus 1 time step for clock drift; HOTP uses a look-ahead of 5 counters. Comparison is constant-time style (XOR accumulation).
- Built-in RFC test vectors with PASS/FAIL per row: HOTP counters 0, 1, 2, 9 (755224, 287082, 359152, 520489) and TOTP at T=59 (94287082), T=1111111109 (07081804), T=1234567890 (89005924), all 8-digit.
- Explanation of OTP vs HOTP vs TOTP and the dynamic truncation steps.
- Only display settings (mode, digits, period) are kept in localStorage, guarded with try/catch. The secret is never stored.
- If `crypto.subtle` is unavailable, the page says so plainly instead of showing fake codes.

## How it works

1. Decode the Base32 secret to bytes.
2. Counter (or `floor(unixTime / period)` for TOTP) becomes 8 big-endian bytes.
3. `HMAC-SHA1(secret, counterBytes)` via WebCrypto.
4. Dynamic truncation: low nibble of the last byte is the offset; take 4 bytes there, clear the top bit.
5. Code = that 31-bit number mod 10^digits, zero-padded.

## Safety and scope

Defensive and educational only, for your own system and learning only. Never test other people's systems without permission. Never paste a real account's TOTP secret into any page you do not control - whoever has the secret can generate your codes forever. This tool makes no network requests and stores no secrets.

## Honest limits

- SHA-1 only, because that is what RFC 4226/6238 authenticator apps use; SHA-256/512 variants exist in the RFC but are not offered here.
- Verification here is a local math check, not a login system: no rate limiting, no replay protection, no account storage. A real server needs all three.
- TOTP depends on the device clock; a wrong clock gives wrong codes.
- `crypto.subtle` needs a secure context (file:// and https qualify in modern browsers; plain http on a remote host does not).
