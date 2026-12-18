# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Use PreparedStatement with setString and MyBatis #{} binding instead of string concatenation or ${} substitution. ORDER BY cannot be bound, so use an XML <choose> allowlist of column names.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-sanitize -->
### sec-header-sanitize — Sanitize values placed in HTTP headers

Pass any request-derived value through SecurityUtil.sanitizeHeaderValue (strips CR, LF and control characters) before setHeader or addHeader.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Allowlist redirect destinations

Route every redirect through SecurityUtil.checkURL (url_safe_domain.xml allow/block list, http/https only) and return 403 on rejection instead of redirecting.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-url -->
### sec-outbound-url — Validate outbound URLs

New outbound fetches and JDBC connections should call SSRFChecker.isSafeOutboundUrl or isSafeJdbcUrl via HttpUtils.checkUrl/openSafeConnection, which resolve the host, reject internal addresses and disable redirects.
<!-- /harness-remediation -->
