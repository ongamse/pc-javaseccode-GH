# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:9TuRXFz9V4SgNxcFfIDsLx -->
### 9TuRXFz9V4SgNxcFfIDsLx — Unsafe deserialization

Untrusted data reached plain ObjectInputStream, a denylist-only AntObjectInputStream, XStream unmarshal with no type permissions, and snakeyaml new Yaml().load. Use the allowlist in org.joychou.security.AntObjectInputStream for Java deserialization, XStream NoTypePermission.NONE plus allowTypes for XStream, and new Yaml(new SafeConstructor()) for YAML; add new types to the allowlist explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:D5EBmhI64agCI2tMQASpjL -->
### D5EBmhI64agCI2tMQASpjL — Hardcoded secrets in config

Hardcoded DB password and cloud access key secret were committed in application.properties; replaced with Spring placeholders ${JSC_DB_PASSWORD} and ${JSC_ACCESS_KEY_SECRET:} (SQLI.java reads spring.datasource.password via @Value). Supply secrets via env/secrets manager and rotate the leaked access key, which remains in git history.
<!-- /harness-remediation -->

<!-- harness-remediation:EPCyf0-N3RXtQRRrywK94P -->
### EPCyf0-N3RXtQRRrywK94P — Server-side template injection

SSTI.velocity passed the request parameter directly to Velocity.evaluate as the template body (RCE via Velocity introspection). It now evaluates a constant template and supplies the user value only as a context variable ($userInput); never pass request data as the template argument of Velocity.evaluate.
<!-- /harness-remediation -->

<!-- harness-remediation:IasQwnrcUj554wZV8Fpzps -->
### IasQwnrcUj554wZV8Fpzps — Cross-site scripting

Controllers return attacker-influenced strings (params, cookies, headers, command/parse output, exception text) straight from @RestController/@ResponseBody as text/html. Added null-safe WebUtils.escapeHtml (Spring HtmlUtils.htmlEscape) and applied it at each response sink; XSS.reflect/show now use the existing XSS.encode; json2Jsonp now also unicode-escapes <, >, & in the JSON body. New endpoints returning request-derived strings should call WebUtils.escapeHtml.
<!-- /harness-remediation -->

<!-- harness-remediation:KIhmKilariFK8-L23jMC98 -->
### KIhmKilariFK8-L23jMC98 — Insecure direct object reference

SQLI.java returned User rows (including password) for any caller-supplied id/username with no ownership check (IDOR). Added private helpers isOwnerOrAdmin/requireOwner/filterOwned based on HttpServletRequest.getUserPrincipal()/isUserInRole("ADMIN") (the Spring Security principal already used in Index/Login); non-owners get AccessDeniedException (403 via the configured handler) or are filtered from lists. Reuse these helpers for any new endpoint that looks up users by a request reference.
<!-- /harness-remediation -->

<!-- harness-remediation:Okl8GtVopGlT2RgaaIAwyK -->
### Okl8GtVopGlT2RgaaIAwyK — HTTP header injection

Request-derived values (params, Origin header, URL-derived filenames) were written straight into response headers (Location, Access-Control-Allow-Origin, Content-Disposition, test1/test2). Added WebUtils.sanitizeHeaderValue (strips CR/LF and other control chars, null-safe) and applied it at each header sink; route any new header written from request data through it.
<!-- /harness-remediation -->

<!-- harness-remediation:PE6tioYvlHHDl3ttC3tICg -->
### PE6tioYvlHHDl3ttC3tICg — SQL injection

SQLI controller and UserMapper built SQL via string concat and MyBatis ${} substitution (Vuln01/02/03, JDBC Statement and PreparedStatement-with-concat). Now use bound parameters (? with setString, #{} in mapper, concat('%', #{_parameter}, '%') for LIKE) and a static column allowlist via <if test> for ORDER BY; use #{} and never ${} with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PrigDTs0_ydWQbP0MVTLZF -->
### PrigDTs0_ydWQbP0MVTLZF — XML external entity

Controllers parsed request XML with default-configured parsers (XMLReader, SAXBuilder, SAXParserFactory, Digester, DocumentBuilderFactory, XStream DomDriver, xlsx-streamer). Apply the same feature trio already used in the *Sec endpoints of XXE.java (disallow-doctype-decl, external-general/parameter-entities=false) before parsing; for XStream pre-parse into a hardened DOM and use DomReader, and for xlsx-streamer pre-validate xml zip parts with a hardened SAXParser.
<!-- /harness-remediation -->

<!-- harness-remediation:Pume8qY5D8LUn5sm8O-Owx -->
### Pume8qY5D8LUn5sm8O-Owx — Path traversal and file upload

FileUpload and PathTraversal built file paths from raw MultipartFile.getOriginalFilename() / request filepath; now FileUpload uses sanitizeFileName + resolveInUploadDir (normalize + startsWith base) and deleteFile is confined to the upload dir, PathTraversal.getImgBase64 resolves against user.dir via toRealPath and rejects escapes, and HttpUtils.imageIO only accepts http(s) URLs. Reuse these base-dir containment checks for any new file I/O on user input.
<!-- /harness-remediation -->

<!-- harness-remediation:T5TMQknWC9sT2Xz6FHBjAc -->
### T5TMQknWC9sT2Xz6FHBjAc — IP spoofing via forwarding header

IPForge.proxy trusted the client-controlled X-Real-IP header as the caller identity; it now uses only request.getRemoteAddr() (still HTML-escaped via WebUtils.escapeHtml). If a reverse proxy is deployed, resolve the real IP server-side from trusted proxies (forward-headers-strategy / RemoteIpValve internalProxies) rather than reading forwarding headers in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:rsB-gCiajYBkdDyVJDU_fd -->
### rsB-gCiajYBkdDyVJDU_fd — Permissive CORS

CORS handlers reflected any Origin (or *) with credentials and CustomCorsConfig left the default allowedOrigins=* ; now CORS headers are only set for origins that pass SecurityUtil.checkURL (the in-project allowlist) and the WebMvc mapping clears allowedOrigins so CustomCorsProcessor does the allowlist check. Use SecurityUtil.checkURL before any Access-Control-Allow-Origin.
<!-- /harness-remediation -->

<!-- harness-remediation:sF7MAcYEJzJfmWXho2GTa3 -->
### sF7MAcYEJzJfmWXho2GTa3 — Command and expression injection

Controllers passed request data to Runtime.exec / sh -c / SpEL / Groovy / Nashorn. Now SecurityUtil.safeCommand (argless allowlist, no shell) feeds exec/ProcessBuilder, CommandInject uses argv with SecurityUtil.cmdFilter, SpEL uses SimpleEvaluationContext; never concatenate request data into a shell string.
<!-- /harness-remediation -->

<!-- harness-remediation:tN6VEEO_NcqeTH-xWZ-76H -->
### tN6VEEO_NcqeTH-xWZ-76H — Server-side request forgery

HttpUtils/SSRF.openStream/Jdbc passed user URLs straight to HTTP clients with redirects on. Added SSRFChecker.isSafeHttpUrl/isSafeHost (http/https only, all resolved IPs must be public, URI/URL host agreement) and every HttpUtils sink now calls it and disables redirects; Jdbc URLs are restricted to scheme + public host + no driver properties. New outbound-request helpers should call SSRFChecker.isSafeHttpUrl and set followRedirects(false).
<!-- /harness-remediation -->

<!-- harness-remediation:z6uUznqYpadcyMq9etJjAM -->
### z6uUznqYpadcyMq9etJjAM — Embedded exploit payload

Fastjson.main embedded a high-entropy base64 TemplatesImpl bytecode payload inline; it now loads it at runtime from the classpath resource /fastjson/templates_payload.json via a private loadPayload() helper. Keep demo exploit payloads out of Java source and in resources.
<!-- /harness-remediation -->
