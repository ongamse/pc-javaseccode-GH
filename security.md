# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Request values reach SQL only through JDBC `?` placeholders or MyBatis `#{}`; `${}` is never used with request data. ORDER BY columns cannot be bound, so pick them from a fixed allowlist (`SQLI.ORDER_BY_COLUMNS`, `<choose>` in `UserMapper.xml`).
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden every XML parser

Set `disallow-doctype-decl` and disable external general and parameter entities on each XML parser, as the `/sec` endpoints in `XXE.java` do. XStream additionally needs a type allowlist, not only XML hardening.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialize-allowlist -->
### sec-deserialize-allowlist — Deserialize through allowlists

Untrusted data is deserialized only with allowlists: `SafeConstructor` for YAML, `AntObjectInputStream.resolveClass` with a class allowlist, and XStream `NoTypePermission` plus `allowTypes`. A denylist alone is not enough.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Confine file paths

Build file paths from request data only through `SecurityUtil.resolveInBaseDir`, which normalizes, checks the base directory and checks the real path. `HttpUtils.imageIO` accepts only http and https URLs.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-shell -->
### sec-no-shell — Run commands without a shell

Commands run as argv arrays, never `sh -c` or `Runtime.exec(String)`, and executables and arguments pass `SecurityUtil.parseAllowedCommand`. SpEL, Groovy and Nashorn input is evaluated only in restricted contexts.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode output by context

Reflected request values are wrapped in `HtmlUtils.htmlEscape`. JSONP callbacks must pass `WebUtils.isValidJsonpCallback`, because HTML escaping does not protect a JavaScript context.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-urls -->
### sec-outbound-urls — Validate outbound URLs

HTTP helpers in `HttpUtils` call `checkUrl()` first: http or https only, no hosts that resolve to internal or link-local addresses, and no followed redirects. New outbound helpers must go through it.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-response-headers -->
### sec-response-headers — Sanitize header values and redirects

Values placed in response headers pass `SecurityUtil.sanitizeHeaderValue`, which strips CR, LF and control characters. Redirect targets pass `SecurityUtil.checkRedirectURL` before any redirect or `Location` header.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-origin -->
### sec-cors-origin — Allowlist CORS origins

Reflect an `Origin` only after `SecurityUtil.checkURL` accepts it, add `Vary: Origin`, and never combine a reflected or wildcard origin with credentials without that check.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-authz-client-ip -->
### sec-authz-client-ip — Authorize against the principal, not request data

User lookups by a client-supplied username call `SQLI.requireOwnerOrAdmin` first. The client IP comes from `request.getRemoteAddr()`, not `X-Real-IP`, unless the peer is a configured trusted proxy.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep secrets out of properties

Credentials in `application.properties` are Spring placeholders such as `${JSC_DB_PASSWORD:}` resolved from the environment. Values already committed stay in git history and must be rotated.
<!-- /harness-remediation -->
