# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL values, allowlist identifiers

Values in SQLI.java and UserMapper use JDBC '?' with setString and MyBatis #{} (LIKE uses concat('%', #{_parameter}, '%')); never use ${} or string concatenation. ORDER BY cannot be bound, so UserMapper.xml selects from an allowlist of column names.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xxe-harden -->
### sec-xxe-harden — Harden every XML parser

Parsers fed by request data set disallow-doctype-decl and disable external entities and XInclude, matching the /sec endpoints in XXE.java. Harden any new parser the same way, or pre-check untrusted archives before a library parses them.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain file paths

Uploads keep only the base name of the client filename (FileUpload.sanitizeFileName) and resolve against a fixed directory with a containment check (resolveUploadPath, PathTraversal real-path check). Reuse these checks for any new file sink.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cmd-code-injection -->
### sec-cmd-code-injection — No shell or evaluator on request data

Commands run as argv with no shell, via the SecurityUtil.cmdArgv, cmdFilter and hostFilter allowlists. SpEL uses a restricted evaluation context, Groovy uses SecureASTCustomizer, and script load() URLs pass SecurityUtil.checkURL. Reuse these helpers for new endpoints.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssti-constant-template -->
### sec-ssti-constant-template — Request data is never template source

SSTI.velocity evaluates a constant template and passes the request value only as a context variable. Never pass request data as the template argument of Velocity.evaluate.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialize-allowlist -->
### sec-deserialize-allowlist — Allowlist deserialization types

AntObjectInputStream accepts only an explicit class allowlist, XStream starts from NoTypePermission with allowTypes, and SnakeYAML uses SafeConstructor. Extend the allowlist rather than adding a deny-list.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xss-escape-output -->
### sec-xss-escape-output — Escape reflected request data

Controller methods that return request-derived strings as text/html wrap them in HtmlUtils.htmlEscape or the existing XSS.encode helper. New text-returning endpoints should do the same.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-validate-urls -->
### sec-ssrf-validate-urls — Validate outbound and JDBC URLs

Call SecurityUtil.isSafeHttpUrl (http/https and internal-address blocklist) before any outbound request, and SecurityUtil.checkJdbcUrl (subprotocol allowlist, no userinfo or query) before DriverManager.getConnection. Disable redirect following where the client allows it.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-in-env -->
### sec-secrets-in-env — Keep secrets out of properties files

application.properties reads the datasource password and access-key secret from SPRING_DATASOURCE_PASSWORD and JSC_ACCESS_KEY_SECRET with no default. Values removed from the file remain in git history and must be rotated.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-idor-owner-check -->
### sec-idor-owner-check — Bind user lookups to the caller

SQLI endpoints that look up a user by a request parameter call requireSelf(Principal, username) and return 403 unless it matches the authenticated principal. Key user lookups on the Principal, not on request parameters.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Sanitize values written to response headers

Use SecurityUtil.sanitizeHeaderValue, which strips CR, LF and NUL, whenever request data goes into a response header such as Origin echoes, Location or content-disposition.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-trusted-proxy-ip -->
### sec-trusted-proxy-ip — Trust forwarded client IP only from known proxies

IPForge honours X-Real-IP only when getRemoteAddr() is in TRUSTED_PROXIES (empty by default). Set it explicitly when deploying behind a reverse proxy.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-allowlist -->
### sec-redirect-cors-allowlist — Allowlist redirect targets and CORS origins

Redirect sinks and CORS handlers gate on SecurityUtil.checkURL (url_safe_domain.xml), fail closed, never combine credentials with a wildcard or reflected origin, and add Vary: Origin. CustomCorsConfig declares explicit allowedOrigins.
<!-- /harness-remediation -->
