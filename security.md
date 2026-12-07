# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Use JDBC PreparedStatement placeholders and MyBatis #{} bindings, never string concatenation or ${}. ORDER BY columns cannot be bound, so pick them from an allowlist in the mapper.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Disable DOCTYPE and external entities (and XInclude) on every parser that reads request data, as the existing */sec endpoints do. For libraries with internal default parsers, pre-check the input with a hardened SAXParserFactory.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-shell-exec -->
### sec-no-shell-exec — Never build shells or expressions from request data

Run commands as an allowlisted argv through SecurityUtil.safeCommandArgv with no shell. Do not pass request data to GroovyShell, Velocity.evaluate or a SpEL context with type or method access; pass it as variables instead.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialize-allowlist -->
### sec-deserialize-allowlist — Allowlist deserialized types

Use SnakeYAML SafeConstructor, XStream with NoTypePermission plus allowTypes, and AllowlistObjectInputStream for Java serialization. Denylists such as AntObjectInputStream do not stop new gadget chains.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode untrusted output

Responses that echo request, cookie or header data go through WebUtils.escapeHtml. JSONP callbacks must pass WebUtils.isValidJsonpCallback.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-and-paths -->
### sec-outbound-and-paths — Validate outbound URLs and file paths

Send outbound requests only through HttpUtils, which calls SecurityUtil.checkSSRFPublicHttp and does not follow redirects. Resolve uploaded or requested file paths against a fixed base and verify containment after normalizing.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-headers-redirects-cors -->
### sec-headers-redirects-cors — Gate headers, redirects and CORS origins

Check request values with SecurityUtil.isSafeHeaderValue before writing headers or cookies. Redirect targets and echoed CORS origins must pass SecurityUtil.checkURL, and a client-supplied IP header is never trusted.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep secrets out of the repository

Read credentials from environment placeholders such as SPRING_DATASOURCE_PASSWORD with no committed default. A removed secret stays in git history and must be rotated.
<!-- /harness-remediation -->
