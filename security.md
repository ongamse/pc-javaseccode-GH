# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Use #{} placeholders in MyBatis and PreparedStatement.setString in JDBC for request values; ${} and string concatenation are not allowed. ORDER BY columns come from a fixed allowlist in the mapper.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers

Every parser that reads request XML disables DOCTYPE and external general/parameter entities, like the existing *Sec endpoints. XStream uses a type allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Resolve file paths under a fixed base

Reduce client-supplied names to a plain file name and verify the normalized or real path stays under the intended base directory before any file access.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-shell -->
### sec-no-shell — Run commands as argv, not shell strings

Commands run as an argv array without a shell, with an allowlist of executables and strict argument validation (SecurityUtil.cmdArgv). SpEL, Groovy and YAML evaluation use restricted contexts and safe constructors.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-urls -->
### sec-ssrf-urls — Validate outbound URLs

Outbound fetches go through SSRFChecker.checkAndParseHttpUrl: http/https only, every resolved address must be public, and redirects are re-validated on each hop.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode reflected values

Strings derived from requests are HTML-escaped (HtmlUtils.htmlEscape) before being returned in a response body. Reuse that encoder instead of adding new ones.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-headers-redirects-cors -->
### sec-headers-redirects-cors — Validate headers, redirects and CORS origins

Strip CR/LF with WebUtils.stripCRLF before writing request data into a header. Redirect targets pass SecurityUtil.checkRedirectURL, and CORS echoes only origins accepted by SecurityUtil.checkURL.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of source

Credentials in application.properties resolve from environment placeholders with empty defaults. Rotate any value that was ever committed, because it remains in git history.
<!-- /harness-remediation -->
