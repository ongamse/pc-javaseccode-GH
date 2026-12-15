# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-base64-untrusted -->
### sec-base64-untrusted — Bound and validate untrusted Base64

Use org.joychou.util.SafeBase64.decode (length cap plus alphabet check) for Base64 from requests, and keep the JWT and remember-me pre-checks in place before library decoding.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialization types

AntObjectInputStream resolves only an allowlist of classes, XStream uses NoTypePermission plus explicit allowTypes, and SnakeYAML uses SafeConstructor. New deserialization sinks must follow the same pattern.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of properties files

Database and access-key credentials come from Spring placeholders (DB_PASSWORD, JSC_ACCESS_KEY_ID, JSC_ACCESS_KEY_SECRET) supplied by the environment. The previously committed values remain in git history and must be rotated.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-input-as-data -->
### sec-template-input-as-data — Never use request input as template source

Velocity evaluates a constant template and receives the request value as a context variable, so user input is data and is never parsed as template code.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-escape-reflected -->
### sec-html-escape-reflected — Escape reflected values

Controllers returning request-derived text as HTML wrap each value with HtmlUtils.htmlEscape (or XSS.encode in the XSS controller) and use String.valueOf for nullable values.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Sanitize response header values

Use SecurityUtil.sanitizeHeaderValue, which strips CR, LF and control characters, for any response header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters and allowlist ORDER BY

JDBC uses PreparedStatement placeholders and MyBatis uses #{} bindings. ORDER BY columns are not bindable, so they go through the allowedSortColumn allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden every XML parser fed request data

Set disallow-doctype-decl and disable external general and parameter entities on each parser, matching the existing *Sec endpoints. XStream uses XppDriver rather than DomDriver.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Confine file access to a base directory

Reduce upload names to a base name, normalize, and require the resolved path to stay inside the intended directory. imageIO accepts only http and https URLs so file: URLs cannot read local files.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets with checkURL

Every redirect target goes through SecurityUtil.checkURL (WebConfig safe and block domain lists) and is rejected with 403 otherwise. Redirect to the value checkURL returns.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Emit CORS headers only for allowlisted origins

Access-Control-Allow-* headers are set only when the Origin passes SecurityUtil.checkURL. The Spring CORS mapping clears default origins so CustomCorsProcessor is the sole decider.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-and-expression-injection -->
### sec-command-and-expression-injection — No shell strings or user-evaluated expressions

Run commands as argv through ProcessBuilder with SecurityUtil.cmdArgsFilter, restrict Groovy with SecureASTCustomizer and SpEL with a limited evaluation context, and pass user values as bindings rather than concatenating them into scripts.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-precheck -->
### sec-ssrf-precheck — Check outbound URLs before connecting

Call SecurityUtil.checkSSRFWithoutRedirect (or the whitelist check) before opening a connection to a request-supplied URL, and keep the SocketHook as defence in depth.
<!-- /harness-remediation -->
