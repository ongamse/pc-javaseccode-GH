# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialized types

Native ObjectInputStream, XStream and SnakeYAML must not load request data with open type resolution. Use AntObjectInputStream (class allowlist), XStream NoTypePermission plus explicit allowTypes, and SnakeYAML SafeConstructor; add new types to the allowlist, never to a denylist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-output-escape -->
### sec-html-output-escape — Escape reflected data

Controller responses default to text/html, so request-derived strings are passed through Spring HtmlUtils.htmlEscape. JSONP callbacks are validated with WebUtils.isValidJsonpCallback rather than escaped.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden every XML parser

XML parsers must disable DOCTYPE and external entities and enable secure processing. Reuse the harden* helpers in XXE.java and the hardened DomDriver for XStream when adding new parsers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-origin-allowlist -->
### sec-cors-origin-allowlist — Allowlist CORS origins

Never echo the request Origin or send * with credentials. Check origins with SecurityUtil.checkCorsOrigin, set Vary: Origin, and give WebMvc CORS mappings explicit allowedOrigins and allowedHeaders.
<!-- /harness-remediation -->
