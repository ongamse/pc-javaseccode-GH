# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-user-record-ownership -->
### sec-user-record-ownership — Check ownership before returning user records

Endpoints that select a user row by a caller-supplied username or id must compare it to the authenticated principal (admins exempt) via SQLI.checkUserAccess, failing closed with AccessDeniedException.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden every XML parser

Set disallow-doctype-decl and disable external general and parameter entities (and XInclude) on every parser or factory before parsing request data, as the existing *Sec methods in XXE.java do.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-url-validation -->
### sec-outbound-url-validation — Route outbound requests through the SSRF helpers

New outbound HTTP calls must validate the URL with SecurityUtil.checkSSRFWithoutRedirect (http/https and a non-internal resolved IP) and disable redirect following; HttpUtils.openConnection is the shared entry point for HttpURLConnection.
<!-- /harness-remediation -->
