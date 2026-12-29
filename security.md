# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist deserialized types

Untrusted data must only reach ObjectInputStream, XStream and SnakeYAML through an allowlist (AntObjectInputStream.resolveClass, XStream allowTypes, SafeConstructor). Add new deserializable types to the allowlists explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssti-template-source -->
### sec-ssti-template-source — Never use request data as template source

Velocity templates are constant; request values are bound as context variables, which Velocity does not re-parse. Do not pass request data as template source.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-idor-ownership -->
### sec-idor-ownership — Check ownership on username-keyed lookups

Use SQLI.requireAccessibleUsername (Spring Security principal; ADMIN may look up anyone) and ownedRecordsOnly for any lookup keyed by a client-supplied username or id.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden every XML parser

Set disallow-doctype-decl and disable external general/parameter entities (and XInclude) on every SAX, DOM, JDOM, Digester and XStream-fed parser, as the existing *Sec endpoints in XXE.java do.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect destinations

Every redirect sink calls SecurityUtil.checkURL (http/https only, URI-parsed host, safe/block domains from url_safe_domain.xml) before redirecting and returns 403 otherwise.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-connect-time-check -->
### sec-ssrf-connect-time-check — Validate the connected IP for outbound fetches

Outbound requests to user-supplied URLs run under SecurityUtil.startSSRFHook/stopSSRFHook so the IP actually connected to is checked, which defeats DNS rebinding between check and use.
<!-- /harness-remediation -->
