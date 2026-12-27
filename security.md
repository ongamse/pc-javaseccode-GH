# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden XML parsers at creation

Every DocumentBuilderFactory, SAXParserFactory and XStream DomDriver in this repo disables DOCTYPE declarations and external entities when it is created, as the */sec endpoints in XXE.java do. Request bodies must never reach a parser that was left on its defaults.
<!-- /harness-remediation -->
