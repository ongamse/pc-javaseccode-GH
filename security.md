# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Use PreparedStatement placeholders and MyBatis #{} instead of string concatenation or ${}. For ORDER BY, pick the column from a fixed allowlist with <choose>.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Disable DOCTYPE declarations and external general and parameter entities on every SAX, DOM, JDOM, Digester and XMLReader before parsing request data, and turn XInclude off.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Contain user-supplied file paths

Reduce client file names to a base name, resolve them against a fixed directory, and check the normalized or real path stays inside it before any file I/O.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-process-exec -->
### sec-process-exec — Run commands without a shell

Spawn processes as argv arrays with no shell, using SecurityUtil.cmdFilter or SecurityUtil.cmdAllowlist for the command and arguments. Evaluate SpEL in a context with no type, method or property access.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization -->
### sec-deserialization — Allowlist deserialized types

Deserialize only allowlisted classes: AntObjectInputStream for Java streams, NoTypePermission plus allowTypes for XStream, and SafeConstructor for SnakeYAML. Add new expected types to the allowlist explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode controller output

Escape request-derived strings with HtmlUtils.htmlEscape before returning them as HTML. Validate JSONP callbacks with WebUtils.isValidJsonpCallback rather than escaping them.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-requests -->
### sec-outbound-requests — Validate outbound URLs

Send user-supplied URLs through SecurityUtil.isSafeRemoteUrl or HttpUtils.openSafeConnection, and JDBC URLs through SecurityUtil.isSafeJdbcUrl. Keep redirect following off in HTTP clients.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-config -->
### sec-secrets-config — Keep secrets out of config files

Reference credentials in application.properties through environment placeholders with no committed default, and rotate any value that was ever committed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-input -->
### sec-template-input — Never evaluate request data as a template

Render a fixed Velocity template and pass request values only as context variables.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Sanitize header and cookie values

Use WebUtils.hasControlChars and WebUtils.sanitizeHeaderValue for request data written to headers, cookies or Location. Reject control characters in Origin and Location.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-origins -->
### sec-redirect-cors-origins — Allowlist redirect and CORS origins

Validate redirect targets with SecurityUtil.checkRedirectURL and CORS origins with SecurityUtil.checkCorsOrigin. Emit CORS headers only for allowlisted origins, never a wildcard or a reflected origin with credentials.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-authz-lookups -->
### sec-authz-lookups — Check ownership on per-user lookups

Call SQLI.checkUserAccess, which reads SecurityContextHolder, before returning a record for a request-supplied username or id. Never trust X-Real-IP or similar headers as the client address; use request.getRemoteAddr() behind a configured trusted proxy.
<!-- /harness-remediation -->
