# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

JDBC code uses PreparedStatement with setString, and MyBatis uses #{} (never ${}); ORDER BY input is mapped to allowlisted column literals via <choose>.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-hardening -->
### sec-xml-hardening — Harden XML parsers

Every parser fed request data disables DOCTYPE and external general/parameter entities and turns XInclude off. Apply the same features to any new XML parser.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Verify path containment before file I/O

Uploaded names are reduced to a base name and resolved with a normalized containment check (FileUpload.safeFileName/resolveInUploadDir). Canonicalize and verify containment before reading or deleting files.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-shell-exec -->
### sec-no-shell-exec — No shell or eval on request data

Commands run as argv through SecurityUtil.parseAllowedCommand with no shell, Groovy runs under SecureASTCustomizer, and SpEL uses a restricted evaluation context. Reuse these helpers for any new exec or eval endpoint.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deser-allowlist -->
### sec-deser-allowlist — Allowlist deserialized types

AntObjectInputStream.resolveClass is an exact-class allowlist, XStream starts from NoTypePermission.NONE, and YAML uses SafeConstructor. Add new deserializable types to those allowlists explicitly rather than using denylists.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-escape -->
### sec-html-escape — Escape reflected output

Route any request-derived string returned to the client through WebUtils.escapeHtml, and validate JSONP callbacks with WebUtils.isValidJsonpCallback.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-check -->
### sec-ssrf-check — Check outbound URLs

New request helpers should go through HttpUtils.isSafeUrl, which requires http(s) and runs SecurityUtil.checkSSRFWithoutRedirect before connecting.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep secrets out of properties

application.properties reads the datasource password and access-key secret from DB_PASSWORD and JSC_ACCESS_KEY_SECRET. Set them at deploy time and rotate the old values, which remain in git history.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-fixed -->
### sec-template-fixed — Never build template text from requests

SSTI.velocity renders a fixed template and passes the request value only as a context variable.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-object-authz -->
### sec-object-authz — Authorize object references

Endpoints that look up a user record by a request-supplied username or id call checkOwnerOrAdmin first; parameterization alone does not stop IDOR.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-sanitize -->
### sec-header-sanitize — Sanitize header values

Use WebUtils.sanitizeHeaderValue (strips CR/LF and control characters) for any response header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-trusted-proxy -->
### sec-trusted-proxy — Trust forwarding headers only from proxies

IPForge returns request.getRemoteAddr() unless the peer is in joychou.security.trusted.proxies, so configure real proxy addresses there instead of trusting X-Real-IP.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-allowlist -->
### sec-redirect-cors-allowlist — Allowlist redirect targets and CORS origins

Redirect sinks and CORS headers go through SecurityUtil.checkURL, with Vary: Origin and no wildcard when credentials are allowed.
<!-- /harness-remediation -->
