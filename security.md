# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain file paths

File names and path parameters are sanitized and resolved against a fixed base directory, with a parent check (and toRealPath for reads) in FileUpload and PathTraversal. Route any new file I/O through these helpers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets

Every redirect goes through SecurityUtil.checkRedirectURL, which allows only a same-site single-slash path or a safe-domain http(s) URL and rejects //host, backslashes and control characters. Reuse it for any new redirect endpoint.
<!-- /harness-remediation -->
