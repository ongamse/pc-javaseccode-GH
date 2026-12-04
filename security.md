# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

SQLI.java and UserMapper use PreparedStatement `?` and MyBatis `#{}` for request values. For ORDER BY, where binding is impossible, use an allowlist of column names in UserMapper.xml; never use `${}` with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode reflected output

Controllers that return request, cookie, header or command-output data as the response body encode it with SecurityUtil.htmlEscape. JSONP callbacks go through SecurityUtil.jsonpCallbackFilter, a strict identifier allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — No shell for command execution

Run commands as ProcessBuilder argv through SecurityUtil.safeCommandArgv (allowlisted executable, filtered arguments), never `sh -c` or Runtime.exec on a string. Evaluate SpEL with SimpleEvaluationContext and never pass request data as template text.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization -->
### sec-deserialization — Restrict deserialized types

Use SnakeYAML SafeConstructor, the XStream security framework (deny all, then allow specific types), and AntObjectInputStream with its class allowlist for request data. Do not add a denylist-only ObjectInputStream.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Every XML parser factory that touches request or uploaded data sets disallow-doctype-decl and disables external general and parameter entities, as the */sec endpoints in XXE.java do. Configure the factory before parsing, not after.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain file paths

File names from uploads or request parameters are reduced to one segment, resolved against a fixed base directory, normalized, and checked to stay inside it (FileUpload.resolveInUploadFolder). Never build a path from getOriginalFilename() or a request parameter directly.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-urls -->
### sec-outbound-urls — Validate outbound URLs

Server-side fetches in HttpUtils, SSRF and Jdbc call SecurityUtil.isSafeHttpUrl or isSafeJdbcUrl before connecting, and every client has redirect following disabled. Reuse these for any new outbound request.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Sanitize response header values

Request-derived values written to response headers, Location or cookies go through SecurityUtil.sanitizeHeaderValue to strip CR, LF and control characters.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-allowlist -->
### sec-redirect-cors-allowlist — Allowlist redirects and CORS origins

Redirect targets go through SecurityUtil.safeRedirectUrl (relative path or allowlisted exact host) and CORS Access-Control-Allow-Origin is set only through SecurityUtil.safeCorsOrigin, with Vary: Origin. Credentials are allowed only for allowlisted origins.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-identity -->
### sec-client-identity — Do not trust forwarding headers

Client identity comes from request.getRemoteAddr(), not X-Real-IP or X-Forwarded-For. Behind a reverse proxy, configure server.forward-headers-strategy for the known proxies. Per-user lookups compare the request username to request.getUserPrincipal() (SQLI.checkOwner) and fail closed with 403.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of source

The database password and access keys in application.properties come from environment placeholders (DB_PASSWORD, JSC_ACCESS_KEY_ID, JSC_ACCESS_KEY_SECRET) with no committed values. Add new credentials the same way; the previously committed values remain in git history and must be rotated.
<!-- /harness-remediation -->
