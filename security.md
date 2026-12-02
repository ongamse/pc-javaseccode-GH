# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

User data goes into JDBC queries through PreparedStatement placeholders and into MyBatis through #{} binding, never string concatenation or ${}. Parts that cannot be bound, such as ORDER BY columns, are chosen from an allowlist in the mapper.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden XML parsers

XML factories and readers that parse request data disallow DOCTYPE and external entities, turn on secure processing and disable XInclude, like the existing */sec endpoints in XXE.java. Libraries without a parser hook, such as xlsx-streamer, are upgraded to a fixed version.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-path-containment -->
### sec-file-path-containment — Confine file paths

File names and paths from requests go through SecurityUtil.sanitizeFileName and SecurityUtil.resolveInDir, which strip directory components and keep the result inside a base directory, symlinks included. Use them for any new upload or file-read endpoint.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — Run commands as argv from an allowlist

Request data never reaches sh -c or a concatenated command string. Use SecurityUtil.safeCommand for an allowlisted executable with validated arguments, or a fixed argv with a single validated argument.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-untrusted-deserialization -->
### sec-untrusted-deserialization — Allowlist deserialized types

Untrusted XStream, ObjectInputStream and YAML input is restricted to an allowlist: XStream uses NoTypePermission plus allowTypes, ObjectInputStream uses AntObjectInputStream, and SnakeYAML uses SafeConstructor.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-escaping -->
### sec-output-escaping — Escape reflected output

Controllers that return request-derived text as HTML wrap it with Spring HtmlUtils.htmlEscape. JSONP callbacks must match an identifier allowlist before being echoed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-url-validation -->
### sec-outbound-url-validation — Validate outbound URLs

Outbound fetches go through the HttpUtils helpers, which allow only http/https, reject internal, loopback, link-local and metadata addresses after resolving the host, and re-validate each redirect hop. New fetches should reuse HttpUtils.validateUrl or HttpUtils.openStream.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-from-env -->
### sec-secrets-from-env — Keep credentials out of config files

Database passwords and access keys in application.properties are Spring ${ENV_VAR} placeholders with no committed value. Credentials that were committed earlier remain in git history and must be rotated.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-evaluation -->
### sec-template-evaluation — Never evaluate request text as a template

Velocity renders a fixed server-side template, and request values are passed only as HTML-escaped context variables.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-record-ownership -->
### sec-record-ownership — Check record ownership

Endpoints that select a record by a client-supplied username or id compare it with the authenticated principal, or require ROLE_ADMIN, before querying. A mismatch raises AccessDeniedException, which becomes a 403.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-and-redirect-validation -->
### sec-header-and-redirect-validation — Sanitize headers and redirect targets

Response header values built from request data pass through SecurityUtil.sanitizeHeaderValue to strip CR, LF and control characters. Redirect targets and CORS origins are accepted only when SecurityUtil.checkURL matches the parsed host against the domain allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Do not trust forwarding headers

The client IP comes from request.getRemoteAddr(). Behind a reverse proxy, configure server.forward-headers-strategy or a RemoteIpValve with trusted proxies instead of reading X-Real-IP or X-Forwarded-For in controllers.
<!-- /harness-remediation -->
