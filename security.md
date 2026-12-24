# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-cors-origin-allowlist -->
### sec-cors-origin-allowlist — Allowlist CORS origins

Only emit Access-Control-Allow-Origin and Access-Control-Allow-Credentials for origins accepted by SecurityUtil.safeCorsOrigin, with Vary: Origin. Never reflect the request Origin or combine a wildcard with credentials.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-outbound-helpers -->
### sec-ssrf-outbound-helpers — Route outbound fetches through the SSRF helpers

Send user-supplied URLs through SSRFChecker.isSafeHttpUrl and HttpUtils.openStream/safeGet, which require public addresses, pin the validated IP and re-check every redirect hop. Validate JDBC URLs with SecurityUtil.checkJdbcUrl.
<!-- /harness-remediation -->
