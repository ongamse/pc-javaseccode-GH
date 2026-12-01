# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Request values reach JDBC and MyBatis through placeholders (PreparedStatement.setString, MyBatis #{}), never concatenation or ${}. ORDER BY cannot be bound, so use a fixed column allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Every parser handling untrusted XML disables DOCTYPE and external general/parameter entities (and XInclude), matching the existing *Sec methods. Apply the same feature set to any new parser.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialized types

Untrusted deserialization uses a fail-closed class allowlist (AntObjectInputStream, XStream security framework, SnakeYAML SafeConstructor). Add new types to the allowlists explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-confine -->
### sec-path-confine — Confine file paths

Uploaded and requested file names are reduced to a base name, resolved against a fixed base directory, normalized, and rejected if they escape it. Reuse this confine-to-base check for any new file I/O.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-shell -->
### sec-no-shell — Run commands without a shell

Commands run as argv arrays with no shell, with free-form input restricted by an allowlist (SafeCommand, SecurityUtil.cmdFilter). Expression engines (SpEL, Groovy) run with restricted contexts.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode reflected output

Request-derived values returned in HTML responses are escaped at the response sink (HtmlUtils.htmlEscape or the XSS encoder), and page templates avoid inlining untrusted values into script blocks.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-outbound -->
### sec-ssrf-outbound — Validate outbound URLs

Outbound requests go through SSRFChecker.isSafeRemoteUrl, which allows http(s) only, resolves every address, blocks loopback, link-local, private and metadata ranges, and runs with redirects disabled.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Keep CR/LF out of headers

Values built from request data are checked with WebUtils.isSafeHeaderValue before setHeader/addHeader, failing closed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets

Redirect targets pass SecurityUtil.safeRedirectUrl, which accepts a same-site path or an allowlisted http(s) host and rejects //, backslashes, userinfo and control characters.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-origin -->
### sec-cors-origin — Restrict CORS origins

Origin is echoed only after SecurityUtil.checkURL passes, with Vary: Origin set. Never combine a wildcard or reflected origin with credentials.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-verify-jwt -->
### sec-verify-jwt — Read JWT claims after verification

Claims are read only from the token returned by the signature verifier, never from JWT.decode on cookie input.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-object-access -->
### sec-object-access — Check object-level access

Endpoints that look up a user by a request parameter require the authenticated principal to match that user or hold ADMIN.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep secrets out of properties files

Passwords and access keys come from environment placeholders with no committed default. Previously committed values remain in history and must be rotated.
<!-- /harness-remediation -->
