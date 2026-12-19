# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `swi-prolog-paymos` (SWI-Prolog pack `paymos`), please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Please include:

- A clear description of the vulnerability and affected file(s)
- Minimal reproduction steps or sample SWI-Prolog code
- SWI-Prolog version (`swipl --version`) and operating system details

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Security Safeguards

1. **Constant-Time Offline Webhook Verification (`paymos_verify_webhook/4`):**
   - Evaluates **all** `(Secret, V1)` pairs using bitwise XOR accumulation across all 64 characters of every lowercase hex digest and bitwise OR match accumulation across every pair with **zero early exit**.
   - Enforces strict `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`), rejects headers over `4096` bytes, control characters (`\u0000-\u001f`, `\u007f-\u009f`, `\u2028-\u2029`), payloads over `1 MiB` (`1048576` bytes), missing/duplicate/leading-zero/non-positive `t=`, more than `16` `v1=` entries, uppercase hex, wrong digest lengths, missing/invalid `now`, invalid explicit `tolerance`, and replay skew exceeding tolerance (`default 300s`).
   - Supports zero-downtime secret rotation via `previous_secret`.
   - See [Paymos Webhook Verification](https://paymos.io/docs/webhooks/verify).

2. **Canonical HMAC-SHA256 Signing & Key Hygiene (`paymos_sign_request/3`):**
   - Signs requests strictly over `{ts}\n{UPPER_METHOD}\n{path}\n{canonical_query}\n{body_sha256_or_empty}` using UTF-8 key bytes and base64 HMAC-SHA256 digests (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp: {unix_seconds}`).
   - Hashes empty bodies to `""` (never `sha256("")`).
   - Rejects raw secret prefixes (`sk_live_`, `sk_test_`, `rs_live_`, `rs_test_`, `whsec_`, `wgt_`) or control characters in `api_key`, `path`, and `query`.
   - Keep Payment keys (`pk_live_*` / `pk_test_*`), Payout keys (`rk_live_*` / `rk_test_*`), API secrets, and webhook signing secrets out of source control and logs.

3. **Path Traversal & Checkout URL Protection (`paymos_validate_path/1`, `paymos_is_safe_checkout_url/1`):**
   - `paymos_validate_path/1` enforces a leading `/`, printable non-whitespace ASCII, and rejects `//`, `.`/`..` dot-segments, `\`, `?`, `#`, control characters, malformed `%` escapes, and single/multi-pass `%2e`/`%2f`/`%25`/`%5c` traversal.
   - `paymos_is_safe_checkout_url/1` strictly allows only `https://checkout.paymos.io/invoice/{safeId}` and `https://pay.paymos.io/i/{safeId}` (`[A-Za-z0-9_-]{1,128}`), rejecting userinfo `@`, explicit `:port`, `?query`, `#fragment`, traversal, and separator-anchored Paymos credential prefixes.

4. **Linear-Time Secret Redaction & Strict RFC 9457 `ProblemDetails` Parsing:**
   - `paymos_redact_secrets/3` operates in strictly linear time without backtracking ReDoS, redacting explicit secrets (`length >= 6`, never matching `[REDACTED]` substrings) before prefix patterns while preserving trailing `[.!?:]+` punctuation and `pk_test_****.` masks.
   - `paymos_parse_problem_details/3` enforces HTTP status `400..599`, strict lowercase `code` (`^[a-z0-9_.-]{1,64}$`), `type` URI allowlist (`"about:blank"` or clean `https://paymos.io/...`), `errors` cap of `50`, secret redaction, and control-character stripping.
