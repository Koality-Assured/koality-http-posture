<div align="center">

![Koality HTTP Posture Banner](assets/koality-http-posture-banner.svg)

# Koality HTTP Posture

<p align="center">
  <img src="assets/koality-http-posture-logo.svg" alt="Koality HTTP Posture Logo" width="128" height="128" />
</p>

**Deterministic HTTP/TLS posture grader with structural CSP parsing.**

[![CI](https://github.com/Koality-Assured/koality-http-posture/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-http-posture/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-http-posture)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slice 2 (Foundation + Structural CSP3 Parser + HSTS & Cookie Evaluation)

`koality-http-posture` evaluates captured HTTP response headers offline, parses `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers structurally per W3C CSP Level 3, evaluates `Strict-Transport-Security` per RFC 6797 (including redirect-chain HTTPS-to-HTTP downgrades), evaluates `Set-Cookie` flags and prefix invariants across every hop in the redirect chain (with value redaction), and emits **findings-only** JSON conforming to the frozen Koality Findings Envelope v0 schema (no letter grades, no numeric scores, no LLM calls, no network access in default mode).

### Implemented (Slices 0–2)

- **Immutable HTTP response capture model** (`url`, `status`, `redirect_chain`, ordered `(name, value)` header pairs preserving duplicates and original casing, optional `body_sha256` and `captured_at`).
- **Strict RFC 8259 JSON loader** with container nesting pre-scan (`MAX_JSON_DEPTH = 64`), `parse_constant` rejecting `NaN`/`Infinity`/`-Infinity`, duplicate object key rejection, and `RecursionError` handling mapped to exit code `3`.
- **Structural W3C CSP Level 3 parser & evaluator** (`http_posture.csp`):
  - Splits comma-separated policy lists (§3.1) and semicolon-separated directives (§2.2.2) with ASCII-only lowercasing; ignores empty segments/directives; detects duplicate directives (**first occurrence wins**).
  - Classifies source expressions: `'self'`, `'none'`, `'unsafe-inline'`, `'unsafe-eval'`, `'strict-dynamic'`, `'unsafe-hashes'`, `'report-sample'`, `'wasm-unsafe-eval'`, nonces, `sha256`/`sha384`/`sha512` hashes, scheme sources, wildcard `*`, host sources (including `*.` wildcard subdomains, ports, paths, IPv6), unquoted keywords, and malformed expressions.
  - Emits the full structured directive tree in top-level `ext_http_csp_policies` (even for passing policies) and in `ext_http_csp_tree` on CSP findings.
  - Evaluates `script-src`/`default-src` (plus `script-src-elem`/`script-src-attr`), `'unsafe-inline'` override semantics (`'strict-dynamic'`, valid nonce, or valid hash), `'unsafe-eval'`, wildcards (`*`, `*.`), dangerous schemes (`data:`, `blob:`, `http:`, `filesystem:`), `object-src` missing/not `'none'`, `base-uri` unset, `frame-ancestors` unset, duplicate directives, unquoted/malformed sources, and deprecated `report-uri` vs. `report-to`.
  - Supports `Content-Security-Policy-Report-Only` cleanly (`ext_http_report_only: true`, severity `info`, without suppressing missing enforcing CSP).
- **Versioned policy pack** ([`policies/http-headers-slice2.json`](policies/http-headers-slice2.json), `http-headers-slice2@0.2.0`):
  - Separates HSTS thresholds (`min_max_age_seconds: 31536000`, `require_include_subdomains: true`, `note_preload: true`) and cookie expectations (`require_secure`, `require_httponly`, `require_samesite`, `allowed_samesite`, `enforce_prefixes`) from the grading engine.
  - Supports explicit custom packs via `--policy <path>` with strict RFC 8259 JSON and semver validation (errors exit `3`).
- **RFC 6797 `Strict-Transport-Security` & redirect-chain downgrade evaluator** (`http_posture.hsts`):
  - Parses quoted, case-insensitive, and duplicate directives per RFC 6797 §6.1 with strict ASCII `[0-9]` `max-age` validation (handles arbitrarily long digit strings without integer overflow); honors only the first STS header field per RFC 6797 §8.1.
  - Evaluates `max-age=0`, short `max-age` against the policy-pack threshold, missing `includeSubDomains`, duplicate headers/directives, and malformed syntax (including values on valueless directives).
  - Notes `preload` when present with an explicit caveat that **preload eligibility and inclusion require a separate check at [hstspreload.org](https://hstspreload.org/) and are never claimed or verified by this tool** (`ext_http_hsts.preload_eligibility_checked: false`).
  - Detects HTTPS-to-HTTP redirect downgrades across all captured hops (and unfollowed 3xx final responses), redacting hop URLs via `endpoint_location()` (no userinfo, query, or fragment).
- **`Set-Cookie` flag & prefix evaluator** (`http_posture.cookies`):
  - Evaluates every `Set-Cookie` header across **all** responses in the captured redirect chain (intermediate hops and final response), handling attribute casing variants.
  - Checks `Secure`, `HttpOnly`, `SameSite` (missing, invalid, policy-disallowed, and `SameSite=None` without `Secure`), cookies over plain HTTP, and case-sensitive `__Host-` / `__Secure-` prefix invariants per RFC 6265bis §4.1.3.
  - **Redacts all cookie values** (`<REDACTED>`) in `ext_http_observed_headers`, messages, `ext_http_cookies`, and `evidence_hash` inputs — raw cookie values are never echoed, and canonical redacted values keep `finding_id` stable across attribute casing and value rotation.
- **Standard header evaluator** (case-insensitive matching, duplicate detection, basic value/syntax checks):
  - `Content-Security-Policy` & `Content-Security-Policy-Report-Only` (structural CSP3 parsing in Slice 1).
  - `Strict-Transport-Security` (RFC 6797 directive evaluation & redirect downgrades in Slice 2).
  - `Set-Cookie` (flags & prefix invariants across the full redirect chain in Slice 2).
  - `X-Content-Type-Options` (`nosniff`, duplicate & invalid detection).
  - `X-Frame-Options` (`DENY` / `SAMEORIGIN`, duplicate & obsolete `ALLOW-FROM` detection).
  - `Referrer-Policy` (W3C token validation, weak effective token observation, duplicate note).
  - `Permissions-Policy` (basic RFC 8941 dictionary syntax check, duplicate note).
  - `Cross-Origin-Opener-Policy` (valid policy tokens, `unsafe-none` observation, duplicate detection).
- **Findings-only Envelope v0 emitter** validated against the vendored schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance in [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md): `Koality-Assured/koality-findings-normalizer@fb3e585`).
  - Deterministic `finding_id`, `evidence_hash`, finding sort order, sorted JSON keys, 2-space indent, LF endings, trailing newline, and epoch sentinel default (`1970-01-01T00:00:00Z`) for byte-identical re-grades.
  - Emits `location.path`, `location.endpoint`, and additive `ext_http_*` fields only — no scores or letter grades.
- **`koality-http-posture` CLI** with offline replay default and read-only stdlib `urllib` live capture strictly gated behind explicit `--allow-live`.

### Not Yet Implemented (Planned Slices 3–5)

| Slice | Status | Scope |
| ----- | ------ | ----- |
| **Slice 0** | **Implemented** | Foundation: capture model, header presence/basic-semantics evaluator, envelope v0 emitter, CLI |
| **Slice 1** | **Implemented** | Structural CSP Level 3 parser (`parse_csp`, directive tree, `strict-dynamic`/nonce/hash/wildcard analysis) |
| **Slice 2** | **Implemented** | HSTS directive evaluation (`max-age`, `includeSubDomains`, `preload` caveat, redirect-to-HTTP) and `Set-Cookie` flag/prefix checks across the full chain |
| Slice 3 | Planned | TLS policy checker (certificate chain, expiry, SAN, protocols, cipher suites vs. versioned Mozilla v5.7 / NIST SP 800-52r2 policy pack) |
| Slice 4 | Planned | Versioned record/replay evidence bundles (`capture` → checksummed bundle → offline-only `grade`) |
| Slice 5 | Planned | Pinned GHCR container image, versioned policy-pack releases, tagged `v0.1.0` |

## Why Structural CSP3 Parsing Matters (Substring-Matching Counterexamples)

Naive header checkers grep for substrings like `'unsafe-inline'`, `script-src`, or `default-src`. That produces both false positives and false negatives:

| Policy snippet | Naive substring matcher | Structural CSP3 parser (`koality-http-posture`) |
| -------------- | ----------------------- | ------------------------------------------------- |
| `script-src 'nonce-rAnd0m' 'strict-dynamic' 'unsafe-inline'` | Flags `'unsafe-inline'` as high risk | Classifies as `http-csp-script-src-unsafe-inline-ignored` (`info`): CSP3 §6.7.2.3 ignores `'unsafe-inline'` when `'strict-dynamic'`, a valid nonce, or a valid hash is present |
| `script-src 'unsafe-inline' 'nonce-!!!'` | Sees `nonce-` and downgrades risk | Rejects `'nonce-!!!'` as `malformed-nonce`; keeps `http-csp-script-src-unsafe-inline` (`high`) because an invalid nonce does not override `'unsafe-inline'` |
| `script-src 'self'; script-src 'unsafe-inline'` | Flags `'unsafe-inline'` as active | Per CSP3 §2.2.2, first directive wins; emits `http-csp-duplicate-directive` (`low`) and does **not** treat the ignored duplicate as active |
| `default-src 'unsafe-inline'; script-src 'self'` | Flags script execution as `'unsafe-inline'` | Resolves `script-src` explicitly instead of falling back to `default-src`; no false script finding |
| `img-src self https://img.example.invalid` | Sees `self` and assumes same-origin allowlist | Flags `self` as `invalid` (`unquoted-keyword`) because CSP keywords require single quotes |
| `default-src 'self'` (alone) | Reports "CSP present — pass" | Flags `object-src` fallback not `'none'`, plus missing `base-uri` and `frame-ancestors` (neither falls back to `default-src`) |

## Honest Limitations

- **Observations, not vulnerability claims:** A missing or weak header is a configuration posture observation, not proof of an exploitable vulnerability. Headers are one defense-in-depth layer.
- **No letter grades or scores:** By design, v1 emits findings only; scoring philosophy belongs in versioned policy packs rather than hardcoded engine ratings.
- **HSTS `preload` caveat:** Presence of the `preload` directive only indicates the header token was observed; preload eligibility and inclusion are checked separately at [hstspreload.org](https://hstspreload.org/) and are never claimed by this tool (`preload_eligibility_checked: false`).
- **Cookie value redaction:** Raw `Set-Cookie` values (and unrecognized attribute values) are replaced with `<REDACTED>` before constructing findings or envelope metadata; malformed headers lacking `=` are redacted in full.
- **CSP3 delimiter boundaries:** Per W3C CSP3 §3.1 and §2.2.2, literal `,` always separates policies and literal `;` always separates directives; percent-encoded `%2C` and `%3B` inside host paths or `report-uri` values are preserved intact.
- **Live capture variance:** `--live --allow-live` performs a single read-only capture for convenience; CDN routing, caching, and A/B headers mean live responses may vary between runs. Offline capture replay (`--input`) is the reproducible default.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-http-posture.git
cd koality-http-posture
python -m pip install -e ".[dev]"
```

## One-Command Demo

Run the offline structural CSP3 grader on the bundled multi-policy fixture (exits `1` because findings are emitted):

```bash
koality-http-posture grade --input tests/fixtures/csp_complex.json
```

## CLI Usage

```bash
# Grade a captured HTTP response offline (default, deterministic)
koality-http-posture grade --input capture.json --out envelope.json

# Read capture JSON from stdin and write envelope to stdout
cat capture.json | koality-http-posture grade --input -

# Stamp an explicit RFC 3339 ingestion timestamp
koality-http-posture grade --input capture.json --ingested-at 2026-12-28T12:00:00Z

# Override the bundled Slice 2 policy pack with a custom versioned pack
koality-http-posture grade --input capture.json --policy policies/http-headers-slice2.json

# Optional read-only live capture (refused without explicit --allow-live)
koality-http-posture grade --live https://example.com --allow-live --method HEAD
```

`python -m http_posture.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Pass — no findings emitted |
| `1` | Findings present in the emitted envelope |
| `2` | Scan error (e.g., network failure during `--live --allow-live` or unexpected runtime error) |
| `3` | Usage, policy, or input error (e.g., missing `--allow-live`, invalid JSON, `NaN`/`Infinity`, duplicate JSON keys, excessive nesting, invalid schema/timestamp) |

### Capture JSON Format (Slice 0)

Headers are stored as an ordered array of `[name, value]` string pairs so duplicates and original field-name casing are preserved losslessly:

```json
{
  "url": "https://example.invalid/app",
  "status": 200,
  "redirect_chain": [],
  "headers": [
    ["Content-Security-Policy", "default-src 'self'"],
    ["Strict-Transport-Security", "max-age=31536000"],
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", "DENY"],
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
    ["Permissions-Policy", "geolocation=()"],
    ["Cross-Origin-Opener-Policy", "same-origin"]
  ],
  "body_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

## Development

```bash
ruff format --check
ruff check
pytest tests
```

## Docker

```bash
docker build -t koality-http-posture:local .
docker run --rm -i koality-http-posture:local grade --input - < capture.json
```

## Primary References

- [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 6797 — HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)
- [hstspreload.org](https://hstspreload.org/) (separate preload eligibility check, not performed by this tool)
- [RFC 6265 — HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265)
- [RFC 6265bis — Cookies: HTTP State Management Mechanism (SameSite & Prefixes)](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)
- [RFC 7034 — HTTP Header Field X-Frame-Options](https://www.rfc-editor.org/rfc/rfc7034)
- [Fetch Standard — X-Content-Type-Options](https://fetch.spec.whatwg.org/#x-content-type-options-header)
- [W3C Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [W3C Permissions Policy](https://www.w3.org/TR/permissions-policy-1/)
- [HTML Standard — Cross-Origin-Opener-Policy](https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policy)
- [RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format](https://www.rfc-editor.org/rfc/rfc8259)
- [Koality Findings Envelope v0](https://github.com/Koality-Assured/koality-findings-normalizer)

## License

MIT — see [LICENSE](LICENSE).
