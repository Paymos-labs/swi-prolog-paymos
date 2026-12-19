# paymos (SWI-Prolog Pack)

Official pure SWI-Prolog package for **[Paymos](https://paymos.io)** — a custodial crypto payment processor accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (11 withdrawal networks; `NEAR` and `SUI` are deposit-only) with unified double-entry merchant balances per asset.

`paymos` is written purely in SWI-Prolog using only built-in standard libraries (`library(crypto)`, `library(base64)`, `library(json)` / `library(http/json)`, `library(uri)`, `library(utf8)`, `library(lists)`). It requires zero external packs, zero C FFI, and performs zero network calls during signing, verification, or testing.

## Features

- **Canonical HMAC-SHA256 Request Signing (`paymos_sign_request/3`, `paymos_sign_request_details/3`)**
  - Produces `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix_seconds}` over `{ts}\n{UPPER_METHOD}\n{path}\n{canonical_query}\n{body_sha256_or_empty}`.
  - Empty request bodies hash to `""` (never `sha256("")`).
  - Strictly validates positive integer Unix timestamps (`1..12` digits), paths, and inputs while rejecting raw secrets or control characters.
- **RFC 3986 Encode-Before-Sort Query Canonicalization (`paymos_canonical_query/2`)**
  - Percent-encodes keys and values under RFC 3986 before sorting lexicographically by ASCII key and value, preserving repeated values and prefixing `?` when non-empty (or `""` when empty).
- **Strict Path Validation (`paymos_validate_path/1`)**
  - Enforces a leading `/`, printable non-whitespace ASCII, and rejects internal `//`, `.`/`..` dot-segments, `\`, `?`, `#`, control characters, malformed `%` escapes, and single/multi-pass `%2e`/`%2f`/`%25`/`%5c` traversal.
- **Fail-Closed Constant-Time Offline Webhook Verification (`paymos_verify_webhook/4`, `paymos_sign_webhook/4`)**
  - Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over raw UTF-8 strings or raw byte lists.
  - Evaluates **every `(Secret, V1)` pair** using bitwise XOR accumulation across all 64 characters of every lowercase hex digest and bitwise OR match accumulation across all pairs with **zero early exit**.
  - Supports `previous_secret` rotation, strict replay tolerance (`0..86400` seconds, default `300`), max `16` `v1=` tokens, max `4096`-byte header, and max `1 MiB` (`1048576` bytes) payload.
- **Strict Hosted Checkout URL Validator (`paymos_is_safe_checkout_url/1`)**
  - Accepts only `https://checkout.paymos.io/invoice/{safeId}` and `https://pay.paymos.io/i/{safeId}` (`[A-Za-z0-9_-]{1,128}`), rejecting userinfo `@`, explicit `:port`, `?query`, `#fragment`, traversal, and separator-anchored Paymos secret prefixes.
- **Linear-Time Secret Redactor (`paymos_redact_secrets/3`)**
  - Redacts explicit secrets (`length >= 6`, skipping substrings of `[REDACTED]`) before prefix patterns, redacts `HMAC-SHA256 key:sig` (including `[REDACTED]:sig`) and `v1=<hex>` signatures, and redacts Paymos key prefixes while preserving trailing `[.!?:]+` punctuation and `pk_test_****.` masks.
- **Strict RFC 9457 `ProblemDetails` Parser (`paymos_parse_problem_details/3`)**
  - Enforces HTTP status `400..599`, strict lowercase `code` (`^[a-z0-9_.-]{1,64}$`), `type` URI allowlist (`"about:blank"` or clean `https://paymos.io/...`), `errors` cap of `50`, secret redaction, and control-character stripping.
- **Canonical Paymos Product Catalog (`library(paymos_catalog)`, re-exported by `library(paymos)`)**
  - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) separated from gold-backed `XAUT` (6 decimal places), 13 deposit / 11 withdrawal networks (`NEAR` and `SUI` deposit-only), 9 `InvoiceStatus` values, 18 webhook event types, and all 45 ISO 4217 fiat currencies with exact minor units.

## Installation

Requires SWI-Prolog `9.0.0` or later:

```bash
swipl pack install paymos
```

Or from a local checkout:

```bash
swipl pack install -y .
```

## Quick Start

Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) use the single shared Paymos Merchant API host `https://api.paymos.io`.

### Sign an API Request

```prolog
:- use_module(library(paymos)).

example_sign(Headers) :-
    paymos_base_url(BaseUrl),
    % BaseUrl = 'https://api.paymos.io'
    paymos_sign_request(
        [api_key("pk_test_key"), api_secret("sk_test_secret")],
        [
            method("GET"),
            path("/v1/invoices"),
            query([status=["paid_over", "paid"], project_id="prj/a", limit=50]),
            timestamp(1700000000)
        ],
        Headers
    ).
    % Headers = [
    %   'Authorization'-"HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
    %   'X-Request-Timestamp'-"1700000000"
    % ]
```

### Verify a Webhook Offline

```prolog
:- use_module(library(paymos)).

example_verify(Header, RawBody, Result) :-
    get_time(T),
    Now is floor(T),
    paymos_verify_webhook(
        Header,
        RawBody,
        [
            secret("whsec_active_placeholder"),
            previous_secret("whsec_previous_placeholder"),
            now(Now),
            tolerance(300)
        ],
        Result
    ).
    % Result = ok(paymos_webhook_verified{...})
    % or Result = error(Reason, Message)
```

### Validate Hosted Checkout URLs, Redact Logs, and Query the Catalog

```prolog
:- use_module(library(paymos)).

?- paymos_is_safe_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX").
true.

?- paymos_redact_secrets("Auth failed for pk_test_key.", [], Safe).
Safe = "Auth failed for [REDACTED].".

?- paymos_stablecoins(Stablecoins), paymos_asset_decimals('XAUT', XautDecimals).
Stablecoins = ['USDT', 'USDC', 'USD1', 'DAI'],
XautDecimals = 6.

?- paymos_fiat_currency('JPY', JpyDp), paymos_fiat_currency('KWD', KwdDp), paymos_fiat_currency('USD', UsdDp).
JpyDp = 0,
KwdDp = 3,
UsdDp = 2.
```

## Running Tests

```bash
swipl -g "run_tests" -t halt tests/paymos_tests.plt
```

The PLUnit suite pins and passes all **20/20** official Paymos SDK conformance vectors from `tests/fixtures/contract.json` (`post_signing`, `post_empty_body_signing`, `get_query_signing`, `webhook`, and all 16 `ton_webhooks` vectors) plus adversarial security tests.

## Pricing & Supported Assets

- **Processing fee:** Standard **1.0%** per settled incoming transfer (floored/rounded down, configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants). No Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and gold-backed `XAUT` (6 decimal places). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).

## Documentation

- [Paymos Documentation Overview](https://paymos.io/docs/overview)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)

## Security

See [SECURITY.md](./SECURITY.md) for security guarantees and vulnerability disclosure instructions (`security@paymos.io`).

## License

MIT © 2026 Paymos Labs. See [LICENSE](./LICENSE).
