# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Request values in SQLI go through PreparedStatement `?` and MyBatis `#{}`, never `${}` or string concatenation. ORDER BY cannot be bound, so UserMapper.xml uses a choose/when allowlist of literal column names.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Every XML parser built from request data disables DOCTYPE and external general/parameter entities. For libraries that build their own parser (XStream DomDriver, xlsx-streamer), pre-parse the payload with a hardened parser that rejects DOCTYPE.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain file paths under a fixed base

Uploaded file names are reduced to their last segment and resolved paths must stay under the base directory (FileUpload.resolveUploadPath, PathTraversal toRealPath check). Canonicalize and contain before any file I/O.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — Run commands without a shell

Commands run as argv with no shell, and new command endpoints should use SecurityUtil.safeCommand (program and argument allowlist). SpEL, Groovy and Nashorn run in restricted contexts, and YAML uses SafeConstructor.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialization types

AntObjectInputStream.resolveClass and XStream accept only an explicit set of types (User, String, Number, Integer). Add new types to the allowlist explicitly instead of denylisting gadget classes.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode untrusted output

Request-derived values written to HTML responses go through WebUtils.htmlEscape. JSONP callbacks are validated by WebUtils.isSafeJsonpCallback (identifier allowlist) because HTML escaping does not stop script injection in application/javascript.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-checker -->
### sec-ssrf-checker — Route outbound fetches through SSRFChecker

New outbound URL fetches call SSRFChecker.isSafeExternalUrl, which allows only http(s) and requires every DNS-resolved address to be external. JDBC URLs from requests are checked for prefix, host and an allowlist of connection properties.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of properties files

application.properties uses environment placeholders (DB_PASSWORD, JSC_ACCESS_KEY_SECRET). The previous values remain in git history and must be rotated.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-input -->
### sec-template-input — Never pass request data as template text

SSTI.velocity evaluates a constant Velocity template and exposes the request value only as a context variable, which Velocity does not re-parse.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-object-ownership -->
### sec-object-ownership — Check ownership before per-user lookups

SQLI handlers call checkUserAccess, which requires the requested user to match request.getUserPrincipal() or the caller to hold ADMIN. New per-record endpoints should call it before querying by a user reference.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Sanitize values written to response headers

Use SecurityUtil.sanitizeHeaderValue (strips CR/LF and control characters) for any response header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Do not trust forwarding headers for client IP

IPForge.proxy returns request.getRemoteAddr(). Behind a reverse proxy, configure trusted-proxy handling in the container (forward-headers-strategy or RemoteIpValve) instead of reading X-Real-IP in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets

All redirect sinks go through SecurityUtil.safeRedirectUrl: a single-slash relative path or an http(s) URL accepted by checkURL, with backslashes and control characters rejected.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Restrict CORS origins

Origins are echoed only after SecurityUtil.checkURL and the WebMvc CORS mapping lists explicit origins. Add new origins to the allowlist; never reflect the request Origin or use '*' with credentials.
<!-- /harness-remediation -->
