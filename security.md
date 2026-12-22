# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters and allowlist identifiers

Request values reach SQL through PreparedStatement placeholders or MyBatis #{} binding, never string concatenation or ${}. ORDER BY columns cannot be bound, so UserMapper.xml selects them from a fixed allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden every XML parser and XStream

Set disallow-doctype-decl and disable external general/parameter entities (and XInclude) on every XML parser before parsing request data, as the existing *Sec endpoints do. XStream uses a deny-by-default type allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Contain file paths and reduce upload names

Reduce client file names with FilenameUtils.getName and resolve paths with a normalize plus base-directory containment check before any file I/O. Reuse FileUpload.resolveInUploadDir for new endpoints.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-script-exec -->
### sec-command-script-exec — No shell or free-form script evaluation of request data

Run commands as an argv array with an allowlisted binary (SecurityUtil.safeCommand / cmdFilter), never sh -c. SpEL, Groovy and Nashorn run in restricted contexts, and the RMI registry sets a JEP 290 filter.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Deserialize only allowlisted types

AntObjectInputStream.resolveClass is deny-by-default with an exact-class allowlist; add new deserializable types to ALLOWED_CLASSES instead of extending a denylist. YAML is loaded with SafeConstructor.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode reflected output and validate JSONP callbacks

Controllers that echo request, cookie or header data call WebUtils.htmlEscape or return JSON. JSONP callbacks must pass WebUtils.isValidJsonpCallback, a dotted-identifier allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-outbound -->
### sec-ssrf-outbound — Validate outbound URLs and JDBC hosts

Every HttpUtils fetch calls SecurityUtil.checkSSRFPublicUrl (http/https only, resolved IP not loopback, link-local or private) and disables redirects. JDBC URLs go through SecurityUtil.checkJdbcUrl with a host allowlist from joychou.jdbc.allowed.hosts.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of the repo

application.properties reads the datasource password and access key secret from environment placeholders with no committed default. Values that were committed remain in git history and must be rotated.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-source -->
### sec-template-source — Never pass request data as template source

SSTI.velocity renders a fixed server-side template and passes request values as VelocityContext data. Request input must never be the template argument of Velocity.evaluate.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-object-ownership -->
### sec-object-ownership — Check object ownership against the principal

SQLI endpoints compare the requested username with request.getUserPrincipal().getName() (requireOwner) and return 403 otherwise. New endpoints taking a user reference should verify it the same way.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Strip CR/LF from header values

Request-derived values written to response headers or cookies pass through SecurityUtil.stripCRLF. Reuse it for any new header built from user input.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Do not trust client IP headers

IPForge.proxy uses request.getRemoteAddr(). Honor forwarded headers only through Spring's trusted-proxy configuration (server.forward-headers-strategy), never raw from arbitrary clients.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-targets -->
### sec-redirect-targets — Validate redirect targets strictly

Redirects use SecurityUtil.checkRedirectURL, which accepts a single-slash same-origin path or a host passing the strict java.net.URI-based checkURL, and rejects backslash and control characters.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Allowlist CORS origins

Access-Control-Allow-Origin is set only when SecurityUtil.checkURL accepts the Origin (url_safe_domain.xml), together with Vary: Origin. Never echo an arbitrary Origin or use a wildcard with credentials.
<!-- /harness-remediation -->
