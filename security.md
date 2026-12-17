# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-ownership-check -->
### sec-ownership-check — Bind user lookups to the authenticated principal

SQLI endpoints used to look up users by a client-supplied username or id. They now take a Principal and call requireSelf() so a caller can only read their own record.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Configure XML parsers before parsing untrusted input

Every XML parser used on request data must disallow DOCTYPE declarations and external entities, as the *Sec endpoints in XXE.java do. XStream and xlsx uploads are covered by a type allowlist and a pre-scan.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Allowlist CORS origins with SecurityUtil.checkURL

Access-Control-Allow-Origin and Allow-Credentials are set only for origins that pass SecurityUtil.checkURL. Never echo a raw Origin header or combine * with credentials.
<!-- /harness-remediation -->
