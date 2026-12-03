# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL values, allowlist identifiers

SQLI.java and UserMapper built SQL by concatenation or MyBatis ${}. Use PreparedStatement placeholders and MyBatis #{} for values (LIKE via <bind>), and an explicit column allowlist for ORDER BY.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden every XML parser

Request XML must be parsed with disallow-doctype-decl, external general/parameter entities off and XInclude off, as the *Sec endpoints in XXE.java do. XStream goes through the hardened SecureDomDriver.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialized types

XStream denies all types by default (NoTypePermission.NONE) and AntObjectInputStream.resolveClass is a class allowlist. Add expected types explicitly instead of maintaining a denylist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Confine user-influenced file paths

Reduce uploaded names to a base name and resolve against the base directory, then normalize and check the result stays inside it (FileUpload.resolveUploadPath). Apply the same check to any new file read or write.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — Run commands as argv, never through a shell

Use SecurityUtil.allowedCommandArgs (program allowlist plus cmdFilter on each token) and pass argv directly. SpEL, Groovy and the RMI registry are restricted rather than given raw request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-encode -->
### sec-html-encode — Encode data echoed into HTML responses

Controllers returning request, cookie or header values as text/html wrap them in Spring HtmlUtils.htmlEscape. login.html follows only same-origin or root-relative redirectUrl values.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-requests -->
### sec-outbound-requests — Route outbound fetches through the SSRF helpers

New HTTP clients call SecurityUtil.checkSSRFWithoutRedirect (all resolved IPs, loopback, link-local and private ranges blocked) and disable redirects. JDBC URLs go through SecurityUtil.checkJdbcUrl.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of application.properties

Datasource password and access keys are Spring placeholders resolved from JSC_DB_PASSWORD, JSC_ACCESS_KEY_ID and JSC_ACCESS_KEY_SECRET. Supply them from the environment and never commit values.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-names -->
### sec-template-names — Select templates by key, never evaluate request text

SSTI.velocity treats the request parameter as a name in a fixed server-side map. Do not pass request data to Velocity.evaluate as template source.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-response-headers -->
### sec-response-headers — Sanitize values written to response headers

Use SecurityUtil.sanitizeHeaderValue (strips CR, LF, NUL) for any setHeader or addHeader call that includes request-derived data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Trust forwarded client IP only from known proxies

IPForge honours X-Real-IP only when the peer address is in joychou.security.trusted.proxies (empty by default). Otherwise use request.getRemoteAddr().
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirects-cors -->
### sec-redirects-cors — Validate redirect targets and CORS origins by strict parse

Use SecurityUtil.checkRedirectURL for every redirect and SecurityUtil.checkCorsOrigin for Access-Control-Allow-Origin. Both parse with java.net.URI and apply the existing host allowlist; never reflect Origin or combine * with credentials.
<!-- /harness-remediation -->
