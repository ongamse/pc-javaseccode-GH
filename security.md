# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Request values reach SQL only through JDBC PreparedStatement placeholders or MyBatis #{} binding, never string concatenation or ${}. ORDER BY columns are mapped from an allowlist to literal SQL.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden XML parsers at construction

Every XML parser fed request data disables DOCTYPE declarations and external general and parameter entities before parsing, and XInclude stays off. Match the settings the existing *Sec endpoints use.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialized types

Java deserialization goes through AntObjectInputStream, which allows only listed classes. YAML loads use SafeConstructor and XStream uses NoTypePermission plus allowTypes. Add new permitted types to the allowlist instead of reverting to a deny-list.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — Run commands as argv from an allowlist

Commands resolve through SecurityUtil.allowedCommand and run as argv without a shell. Never build a sh -c string from request data, and do not evaluate request data as Groovy, SpEL or Velocity source.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain file paths

Client-supplied file names and paths are normalized against a fixed base directory and rejected if they escape it. Uploaded names are sanitized before touching the filesystem.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-outbound -->
### sec-ssrf-outbound — Validate every outbound URL

Outbound fetches go through HttpUtils.isSafeUrl or openSafeConnection, which call SecurityUtil.checkSSRFWithoutRedirect and disable redirect following. New HTTP clients must use the same route.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode reflected output

Values returned in text/html bodies are encoded with Spring HtmlUtils.htmlEscape at the sink. Values placed in response headers pass through SecurityUtil.crlfFilter to strip CR and LF.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-allowlist -->
### sec-redirect-cors-allowlist — Gate redirects and CORS origins

Redirect targets and echoed Origin values must pass SecurityUtil.checkURL before use. Keep explicit allowedOrigins alongside allowCredentials(true) and never reflect an arbitrary Origin.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-authz-and-proxy-headers -->
### sec-authz-and-proxy-headers — Bind lookups to the caller and distrust forwarding headers

User-keyed lookups call SQLI.requireUserAccess so only the principal or an ADMIN reads a record. X-Real-IP is honoured only when the peer is listed in joychou.security.trusted.proxies.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of properties files

Database passwords and access keys are read from environment placeholders such as DB_PASSWORD. Values committed earlier remain in git history and must be rotated.
<!-- /harness-remediation -->
