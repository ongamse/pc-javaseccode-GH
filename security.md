# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Strip CR/LF from response header values

Request-derived values placed into response headers go through SecurityUtil.stripCRLF first. Use it for any new header value taken from user input.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-hardened-parsers -->
### sec-xml-hardened-parsers — Disable DOCTYPE and external entities in XML parsers

Every XML parser that reads request data sets disallow-doctype-decl and turns off external general and parameter entities, as the repo's *Sec endpoints do. Apply the same configuration to any new parser.
<!-- /harness-remediation -->
