# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:9TuRXFz9V4SgNxcFfIDsLx -->
### 9TuRXFz9V4SgNxcFfIDsLx — Untrusted deserialization used a plain ObjectInputStream, a denylist-only AntObjectInputStream, XStream with n

Untrusted deserialization used a plain ObjectInputStream, a denylist-only AntObjectInputStream, XStream with no type permissions and a default SnakeYAML Yaml(). AntObjectInputStream is now default-deny with an exact class allowlist and is also used by /rememberMe/vuln, XStreamRce uses NoTypePermission.NONE plus allowTypes(String, User), and Rce.yarm uses SafeConstructor. Add new allowed types explicitly to ALLOWED_CLASSES / allowTypes instead of reverting to denylists.
<!-- /harness-remediation -->

<!-- harness-remediation:D5EBmhI64agCI2tMQASpjL -->
### D5EBmhI64agCI2tMQASpjL — application.properties held a literal DB password and an Alibaba-style access key id/secret; replaced with Spr

application.properties held a literal DB password and an Alibaba-style access key id/secret; replaced with Spring ${ENV_VAR:} placeholders (JSC_DB_PASSWORD, JSC_ACCESS_KEY_ID, JSC_ACCESS_KEY_SECRET) read by SQLI via @Value. Credentials remain in git history and must be rotated; keep secrets in env, never in properties.
<!-- /harness-remediation -->

<!-- harness-remediation:EPCyf0-N3RXtQRRrywK94P -->
### EPCyf0-N3RXtQRRrywK94P — SSTI.velocity passed the request param straight to Velocity.evaluate as template text

SSTI.velocity passed the request param straight to Velocity.evaluate as template text. It now treats the param as a name looked up in a fixed server-side allowlist map (unknown names get HTTP 400), so only constant template text is evaluated. Never pass request data as template source in this repo.
<!-- /harness-remediation -->

<!-- harness-remediation:IasQwnrcUj554wZV8Fpzps -->
### IasQwnrcUj554wZV8Fpzps — Controllers returned request-derived strings (params, cookies, headers, exception text, process output) as raw

Controllers returned request-derived strings (params, cookies, headers, exception text, process output) as raw text bodies, giving reflected XSS. Fixed by Spring HtmlUtils.htmlEscape (or XSS.encode in XSS.java) at each return sink; JSONP callbacks are now validated against ^[A-Za-z0-9_.$]{1,128}$ via WebUtils.isValidJsonpCallback/json2Jsonp (HTML-escaping a callback is not a valid JS control); login.html passes the context path via a data-ctx attribute instead of th:inline=javascript. Next time encode any user-influenced value at the response sink and validate JSONP callback names.
<!-- /harness-remediation -->

<!-- harness-remediation:KIhmKilariFK8-L23jMC98 -->
### KIhmKilariFK8-L23jMC98 — SQLI endpoints looked up users by request-supplied username/id with no ownership check although WebSecurityCon

SQLI endpoints looked up users by request-supplied username/id with no ownership check although WebSecurityConfig authenticates every /sqli request (roles USER/ADMIN). Added SQLI.authorizeUsername/isAdmin using HttpServletRequest.getUserPrincipal()/isUserInRole("ADMIN") and throw Spring Security AccessDeniedException (handled as 403 by the configured AccessDeniedHandler); non-admins only get their own record, so new user-lookup endpoints should call these helpers.
<!-- /harness-remediation -->

<!-- harness-remediation:Okl8GtVopGlT2RgaaIAwyK -->
### Okl8GtVopGlT2RgaaIAwyK — Request-derived values (params, Origin header, URL-derived file name) were written straight into response head

Request-derived values (params, Origin header, URL-derived file name) were written straight into response headers in CRLFInjection, Cors, OriginFilter, SSRF.openStream and URLRedirect.setHeader. Added WebUtils.sanitizeHeaderValue (strips CR/LF and all ISO control chars, null-preserving) and applied it at each header sink; reuse it for any new response header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PE6tioYvlHHDl3ttC3tICg -->
### PE6tioYvlHHDl3ttC3tICg — SQLI.java built SQL by concatenating request params (JDBC Statement/prepareStatement) and UserMapper used MyBa

SQLI.java built SQL by concatenating request params (JDBC Statement/prepareStatement) and UserMapper used MyBatis ${} for username/like/order by. Now JDBC uses PreparedStatement with setString, the mapper uses #{} (concat('%', #{_parameter}, '%') for LIKE), and ORDER BY is chosen from an allowlist (id/username/password) via a <choose> in UserMapper.xml plus SQLI.allowedSortColumn; never use ${} with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PrigDTs0_ydWQbP0MVTLZF -->
### PrigDTs0_ydWQbP0MVTLZF — XXE.java vuln endpoints used default SAX/DOM/JDOM/Digester parsers; applied the repo's own *Sec pattern (disal

XXE.java vuln endpoints used default SAX/DOM/JDOM/Digester parsers; applied the repo's own *Sec pattern (disallow-doctype-decl plus external general/parameter entities off, and XInclude off with secure-processing for the xinclude endpoint). XStreamRce hardens DomDriver via createDocumentBuilderFactory override; xlsxStreamerXXE pre-scans each XML zip part with a hardened SAXParserFactory (DOCTYPE rejected) since xlsx-streamer 2.0.0 exposes no parser config. Prefer upgrading xlsx-streamer to 2.1.0+ and always configure parser factories before parsing.
<!-- /harness-remediation -->

<!-- harness-remediation:Pume8qY5D8LUn5sm8O-Owx -->
### Pume8qY5D8LUn5sm8O-Owx — FileUpload and PathTraversal built file paths from raw client input (getOriginalFilename, filepath param) and

FileUpload and PathTraversal built file paths from raw client input (getOriginalFilename, filepath param) and HttpUtils.imageIO accepted any URL protocol (file:). Added sanitizeFileName/resolveUploadPath (basename + normalize + startsWith base) in FileUpload, a toRealPath containment check against user.dir in PathTraversal.getImgBase64, and an http/https protocol check in HttpUtils.imageIO; reuse these instead of concatenating user input into paths.
<!-- /harness-remediation -->

<!-- harness-remediation:T5TMQknWC9sT2Xz6FHBjAc -->
### T5TMQknWC9sT2Xz6FHBjAc — IPForge.proxy trusted the client-supplied X-Real-IP header as the client IP; it now uses request.getRemoteAddr

IPForge.proxy trusted the client-supplied X-Real-IP header as the client IP; it now uses request.getRemoteAddr() (HTML-escaped) and ignores forwarding headers. If real-IP behind a proxy is needed, configure server.forward-headers-strategy / a trusted-proxy allowlist instead of reading headers directly.
<!-- /harness-remediation -->

<!-- harness-remediation:rsB-gCiajYBkdDyVJDU_fd -->
### rsB-gCiajYBkdDyVJDU_fd — CORS endpoints reflected the raw Origin header (or '*') with credentials, and used SecurityUtil.checkURL which

CORS endpoints reflected the raw Origin header (or '*') with credentials, and used SecurityUtil.checkURL which accepts full URLs with paths/userinfo. Added SecurityUtil.checkCorsOrigin (parses scheme/host/port, rejects null/userinfo/path/query, then applies the existing checkURL safe-domain allowlist, returns canonical origin); Cors, OriginFilter now emit ACAO/ACAC only for allowed origins with Vary: Origin, and CustomCorsConfig uses explicit allowedOrigins with allowCredentials. Use checkCorsOrigin for any new CORS header code.
<!-- /harness-remediation -->

<!-- harness-remediation:sF7MAcYEJzJfmWXho2GTa3 -->
### sF7MAcYEJzJfmWXho2GTa3 — Rce, CommandInject, SpEL passed request data to sh -c, Runtime.exec(String), Nashorn load(), GroovyShell and a

Rce, CommandInject, SpEL passed request data to sh -c, Runtime.exec(String), Nashorn load(), GroovyShell and an unrestricted SpEL context. Now commands are split into argv with no shell, checked against an allowlist and SecurityUtil.cmdFilter; the Nashorn URL goes through SecurityUtil.checkURL with --no-java and is passed as a binding; Groovy accepts arithmetic only (regex plus SecureASTCustomizer); SpEL uses a StandardEvaluationContext with no method/constructor resolvers and no type locator (Spring 4.3 has no SimpleEvaluationContext). TomcatFilterMemShell (an intentional backdoor filter) and
<!-- /harness-remediation -->

<!-- harness-remediation:tN6VEEO_NcqeTH-xWZ-76H -->
### tN6VEEO_NcqeTH-xWZ-76H — HttpUtils sent user-supplied URLs straight to many HTTP clients and followed redirects

HttpUtils sent user-supplied URLs straight to many HTTP clients and followed redirects. Every HttpUtils sink now calls validateUrl (SecurityUtil.isHttp + SSRFChecker.isInternalIpByUrl, fail closed) first, and redirects are disabled or followed manually via openValidatedStream, which validates each hop. Reuse openValidatedStream for any new URL fetch, including SSRF.openStream. Jdbc endpoints now require an allowlisted host and allowlisted properties (joychou.jdbc.allowed-hosts).
<!-- /harness-remediation -->
