# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-ssrf-outbound-guard -->
### sec-ssrf-outbound-guard — Guard outbound and JDBC URLs

Outbound fetches go through HttpUtils.isSafeUrl (http/https only, internal addresses blocked, redirects disabled) and JDBC URLs through SecurityUtil.checkJdbcURL, which accepts only jdbc:<proto>://host[:port][/db] with no properties. Reuse these helpers for any new outbound or JDBC sink.
<!-- /harness-remediation -->
