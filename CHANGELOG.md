# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-05

### Fixed

- The SSL/TLS check returns certificate details and findings after connecting to servers with expired, mismatched, or untrusted certificates. Previously the handshake stopped at the first verification error and returned a connection error.
- SSL/TLS diagnostics check the hostname independently of certificate-chain verification. Chain errors include the verifier's details. Certificates that have just expired or whose validity period has yet to begin get dedicated findings. Self-signature detection checks both the issuer name and the certificate's signature.

### Security

- The backend now requires Go 1.27.4, up from 1.26.4. CI uses the version in `go.mod` for builds, tests, and vulnerability scans. The update includes standard-library security fixes for `net/http` and `crypto/x509`.
- The two advisories `npm audit` reported against development dependencies are resolved: `cross-spawn` (command and argument injection on Windows) and `zod` (memory exhaustion while validating). Both reached the tree through ESLint and its React Hooks plugin, neither ships in the nginx image, and both were fixed by a lockfile update with no change to `package.json`.

### Added

- Vitest with jsdom and Testing Library for the frontend, wired into CI and the local pre-PR checks. The initial suite covers the translation layer (dictionary lookup, placeholder interpolation, plural selection, fallback to English), the API wrapper (including that an error response keeps its translation key), and `HeaderCard` rendered through `I18nProvider` in both languages, which exercises the whole path from a backend key to displayed text.
- `govulncheck` scans the backend in CI and is included in the local pre-PR checks. The backend has no third-party Go dependencies, so the scan covers the standard library. CI fails when the scan finds calls to vulnerable functions.
- GitHub releases publish GHCR images for `linux/amd64` and `linux/arm64` with an SBOM and signed build provenance. The workflow applies public tags after both images are built and attested. `latest` follows the highest published stable version, and `X.Y` follows the highest patch in that series. If a registry write leaves the pair out of sync, see the [release recovery steps](CONTRIBUTING.md#if-the-workflow-fails). `docker-compose.ghcr.yml` runs the published images without a local build.

### Changed

- The frontend builds on Node 26, up from 24, in both the Docker build stage and CI. Node 26 (Lithium) entered Active LTS in October 2026; 24 is now in maintenance. Dependabot still holds the major version, so the next move waits for 27 to enter LTS.
- The SSL/TLS check completes the handshake to collect the presented chain, then verifies it against the system trust store. The scanner sends no credentials and reads no application response. The SSRF dialer inspects the resolved IP before connecting.
- Both Dockerfiles run their build stage on the build host (`--platform=$BUILDPLATFORM`) and cross-compile for the target. The Go binary is built with `GOARCH`, and the frontend bundle is architecture-independent, so neither build stage runs under emulation.

## [0.2.0] - 2026-12-05

### Fixed

- **The published repository could not be built at all.** `backend/.gitignore` had an unanchored `server` pattern, which matched the `backend/cmd/server/` directory and excluded the entire entry point from version control. Anyone cloning the repository hit a failure on both `go run ./cmd/server` and `docker compose up --build`. The pattern is now anchored to `/server`.
- `parseURL` returned a `nil` error alongside an empty URL when the input had no host, letting an empty target reach the scanners.

### Security

- `internal/safehttp` now returns typed errors (`BlockedAddressError`, `UnresolvableHostError`) and sentinels for each rejection reason, so callers classify failures with `errors.Is`/`errors.As` instead of matching message text.
- **SSRF protection rewritten.** The previous check resolved DNS once before the request and was bypassable by DNS rebinding, and redirects were followed without re-validation — a public host could simply redirect to `169.254.169.254`. The new `internal/safehttp` package validates the actual resolved IP in a `net.Dialer.Control` hook immediately before every TCP connection, so redirects and rebinding are both covered. Blocked ranges now also include CGNAT, IPv4-mapped IPv6, and other special-use networks.
- `ScanCORS` followed redirects with no limit at all; all scanners now share the same capped, re-validated client.
- Non-`http`/`https` redirect targets (`file://`, `gopher://`) are rejected.
- Environment proxies are ignored, since routing through a proxy would defeat the connect-time IP check.
- **Rate limiting no longer trusts `X-Forwarded-For` by default.** Spoofing that header previously bypassed the limiter entirely. Set `SHIELDSCAN_TRUST_PROXY=true` only when running behind a reverse proxy that overwrites it.
- **Rate limiting under Docker Compose was shared by all users.** nginx set only `X-Real-IP`, which the backend never reads, so every request was attributed to the nginx container's IP and all users competed for a single 30 req/min bucket — one user could lock out everyone. nginx now overwrites `X-Forwarded-For` with `$remote_addr` (not `$proxy_add_x_forwarded_for`, which appends and leaves the client-supplied value first), and the backend is configured to trust it.
- **The backend port is no longer published to the host under Docker Compose.** It uses `expose` instead of `ports`, so nginx is the only route in. Publishing it while trusting `X-Forwarded-For` would have let anyone bypass the proxy and spoof the header at will.
- **NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215) was not blocked.** It is a separate range from the well-known `64:ff9b::/96` and is not covered by any `net.IP` classification method, so on a NAT64-capable host it could translate to internal IPv4 addresses.
- The rate limiter's IP map grew without bound; expired entries are now swept periodically.
- The HTTP server now sets read/write/idle timeouts, closing a Slowloris exposure.
- The backend container runs as a non-root user.

### Added

- **English interface.** The UI is available in English and Japanese, detected from the browser on first load and switchable from a toggle in the header; the choice is stored in `localStorage` and reflected in `<html lang>`. Resolves the request in nobuo-miura/ShieldScan#18.
- `internal/msg`, which defines every translation key the scanners emit, and a test that checks each one exists in both dictionaries with matching placeholders.
- `frontend/src/api.js`, which centralizes the POST-and-decode logic the five scan tabs repeated and turns an error response into an `ApiError` carrying the translation key.
- `frontend/src/i18n`, a small translation layer (dictionary lookup, `{{name}}` interpolation, `Intl.PluralRules` for counts, `Intl.DateTimeFormat` for dates) with no new runtime dependency.
- GitHub Actions CI: gofmt, `go vet`, `go test -race` with coverage, `golangci-lint`, ESLint, frontend build, and a Docker Compose build plus smoke test that verifies a clean clone actually runs.
- Dependabot for Go modules, npm, GitHub Actions, and Docker base images.
- Tests for `internal/safehttp`, `internal/handlers`, and `internal/models`, covering SSRF blocking, rate limiting, and history behavior.
- `SECURITY.md`, `CONTRIBUTING.md`, issue and pull request templates.
- `golangci-lint` configuration.
- ESLint configuration and `npm run lint`.
- `.dockerignore` for both services.
- `SHIELDSCAN_ALLOW_PRIVATE` to permit scanning private addresses during local development.
- `PORT` environment variable for the backend listen port, validated at startup.

### Changed

- **Breaking: scan findings are returned as translation keys, not text.** `description`, `advice`, `title`, `test_name`, `detail`, `issues`, `parse_error` and `connect_error` are now objects of the form `{"key": "...", "params": {...}}` instead of Japanese strings, and the text lives in `frontend/src/i18n/locales/`. This keeps the server language-neutral, so switching the UI language also re-renders stored scan history. API clients that read those fields need updating.
- **Breaking: error responses carry a translation key too.** `{"error": "invalid URL"}` is now `{"error": {"key": "api.error.invalid_url"}}`, with `params` where a value is interpolated (the rejected IP, the unresolvable host, the allowed method). Validation failures are mapped from typed errors in `internal/safehttp` rather than from error strings, so the client never has to parse English prose to tell cases apart.
- **Breaking: `same_site` is an empty string when the attribute is absent**, instead of the Japanese literal `"未設定"`. The display text is now chosen by the client.
- `advice` is omitted from the response when a header has nothing to improve, rather than being an empty string.
- Scan functions (`Analyze`, `ScanCORS`, `AuditCookies`, `CheckSSL`) now take a `context.Context`, so a client disconnect cancels the outbound scan.
- Frontend bundle is split into separate `recharts` and `react` chunks, improving cache reuse and clearing the 500 kB chunk warning.
- `package.json` renamed from `security-header-analyzer` to `shieldscan-frontend`, with `package-lock.json` regenerated to match.
- Base images pinned: `alpine:3.24`, `nginx:1.30.4-alpine` (the stable line — 1.31 is mainline), `node:24-alpine`.
- All npm dependencies updated; a high-severity `postcss` advisory is resolved.

### Removed

- Dead code found by ESLint: an unused `useRef` import, an unused `severityConfig` map, and an unused `worstSeverity` computation.

## [0.1.0] - 2026-06-08

Initial release: security header scoring, CORS scan, JWT analyzer, SSL/TLS check, cookie audit, scan history, and Docker Compose setup.

This version was never tagged. A packaging bug kept the published tree from building at all — see the first entry under 0.2.0 — so v0.2.0 is the first release you can actually clone and run.

[Unreleased]: https://github.com/nobuo-miura/ShieldScan/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/nobuo-miura/ShieldScan/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/nobuo-miura/ShieldScan/releases/tag/v0.2.0
[0.1.0]: https://github.com/nobuo-miura/ShieldScan/commit/7c52badde89c349901a60d46199ca9c524cfe0e9
