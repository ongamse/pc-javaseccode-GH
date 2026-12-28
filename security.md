# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-owner-check -->
### sec-owner-check — Check record ownership on lookups

Per-user lookups in SQLI endpoints validate the id and call SQLI.checkOwner, which compares the authenticated principal with the record owner and fails closed with 403. Reuse it for any new per-user lookup.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-confinement -->
### sec-file-confinement — Confine file paths to an allowed directory

Request-supplied file names and paths are reduced with safeFileName and confined with normalize plus a base-directory check (FileUpload, PathTraversal). Reuse these checks for any new file I/O on request data; HttpUtils.imageIO accepts only http and https URLs.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-safe-url -->
### sec-ssrf-safe-url — Validate outbound URLs before connecting

Call SSRFChecker.isSafeUrl before any outbound request: http/https only, no userinfo, and every DNS-resolved address must be public. Keep automatic redirects disabled. JDBC URLs must match the allowed drivers and joychou.jdbc.allowed-hosts, which is empty (fail closed) by default.
<!-- /harness-remediation -->
