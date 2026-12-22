# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-deserialize-allowlist -->
### sec-deserialize-allowlist — Allowlist deserialized types

Deserialization in this repo goes through AntObjectInputStream (blocklist plus class allowlist), XStream with NoTypePermission and explicit allowTypes, and SnakeYAML SafeConstructor. Add new types to the allowlists explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of properties files

Secrets in application.properties are read from environment placeholders such as ${SPRING_DATASOURCE_PASSWORD:}. Never commit credentials, and rotate any value that was previously committed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-escape-output -->
### sec-html-escape-output — Escape reflected output

Controllers that echo request, cookie, header or command-derived data as text/html pass it through Spring HtmlUtils.htmlEscape or XSS.encode. New endpoints that echo untrusted data should do the same or set a non-HTML content type.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-safe-redirect -->
### sec-safe-redirect — Route redirects through safeRedirectUrl

Redirect targets go through SecurityUtil.safeRedirectUrl, which allows only same-origin paths or the checkURL allowlist and rejects control characters, backslashes, //host and userinfo. It fails closed.
<!-- /harness-remediation -->
