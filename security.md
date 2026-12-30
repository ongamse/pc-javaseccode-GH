# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-html-escape-output -->
### sec-html-escape-output — Escape request data written to responses

Controllers here return strings as text/html, so request-derived values go through Spring HtmlUtils.htmlEscape (or XSS.encode) before being returned, and JSONP callbacks are checked with WebUtils.isValidJsonpCallback.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-sanitize -->
### sec-header-sanitize — Sanitize values written to response headers

Use SecurityUtil.sanitizeHeaderValue, which strips CR/LF and control characters, for any setHeader/addHeader call that uses request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Only emit CORS headers for allowlisted origins

Emit Access-Control-Allow-Origin only when SecurityUtil.checkURL accepts the Origin, never combine a wildcard or reflected origin with credentials, and set explicit allowedOrigins in CorsConfiguration.
<!-- /harness-remediation -->
