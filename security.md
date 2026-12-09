# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:deserialization-allowlist -->
### deserialization-allowlist — Deserialize with allowlists, never denylists

Deserialization sinks used no filter or a class denylist (AntObjectInputStream). AntObjectInputStream.resolveClass is now an allowlist and Deserialize.rememberMe endpoints both use it; Rce.yarm uses SnakeYAML SafeConstructor; XStreamRce uses NoTypePermission plus allowTypes(User, String, Integer). Add new deserializable types to those allowlists explicitly, never a denylist.
<!-- /harness-remediation -->

<!-- harness-remediation:secrets-from-env -->
### secrets-from-env — Keep credentials out of properties files

application.properties committed the datasource password and the jsc.accessKey id/secret; they now resolve from JSC_DB_PASSWORD, JSC_ACCESS_KEY_ID and JSC_ACCESS_KEY_SECRET via Spring placeholders with no default (passed through in docker-compose.yml). Keep credentials out of properties files and rotate the old values, which remain in git history.
<!-- /harness-remediation -->

<!-- harness-remediation:velocity-ssti -->
### velocity-ssti — Bind user input into the Velocity context, not the template

SSTI.velocity passed the request parameter as Velocity template source to Velocity.evaluate. It now evaluates a constant server-side template and binds the user value as the context variable userInput, which Velocity does not re-parse. Never pass request data as the template argument of Velocity.evaluate; bind it into the VelocityContext instead.
<!-- /harness-remediation -->

<!-- harness-remediation:xss-output-encoding -->
### xss-output-encoding — Escape user-influenced data in responses; validate JSONP callbacks

Controllers returned request/cookie/header/process/exception data as text/html unescaped, and WebUtils.json2Jsonp HTML-escaped the callback (not valid JS-context encoding). Reflected strings now go through Spring HtmlUtils.htmlEscape (or XSS.encode in XSS.java), and JSONP callbacks are validated by WebUtils.isValidJsonpCallback (dotted JS identifier allowlist, fail with 'error'); login.html reads the context path from a meta tag instead of th:inline=javascript. Escape any new String response that includes user-influenced data, and validate JSONP callbacks with the shared helper.
<!-- /harness-remediation -->

<!-- harness-remediation:idor-ownership-checks -->
### idor-ownership-checks — Check ownership on user-referencing endpoints

SQLI endpoints looked up users by caller-supplied username/id with no ownership check. Added Authentication-based checks in SQLI.java (canAccess/requireAccess: owner or ROLE_ADMIN from WebSecurityConfig, AccessDeniedException -> 403); fuzzy search results are filtered to the caller for non-admins. New endpoints taking user references should apply the same check.
<!-- /harness-remediation -->

<!-- harness-remediation:header-injection -->
### header-injection — Sanitize CR/LF in response header values

Request-derived values (url param, Origin header, test1/test2 params, download filename from URL) were passed straight to HttpServletResponse headers. Added WebUtils.sanitizeHeaderValue (strips CR/LF and other ISO control chars, keeps tab, null-safe) and applied it at each header sink; reuse it for any new response header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sql-bound-params -->
### sql-bound-params — Bind SQL parameters and allowlist ORDER BY columns

SQLI.java and UserMapper (annotation and XML) built SQL via string concat, MyBatis ${} and PreparedStatement over concatenated SQL. Values now use bound parameters (? / #{}, concat('%', #{_parameter}, '%') for LIKE), and ORDER BY uses an exact-match column allowlist in SQLI.allowedSortColumn plus a <choose> in UserMapper.xml; never use ${} for user input.
<!-- /harness-remediation -->

<!-- harness-remediation:xxe-disable-doctype -->
### xxe-disable-doctype — Disable DOCTYPE and external entities in XML parsers

XXE vuln endpoints in XXE.java parsed attacker XML with default-configured factories; applied the same disallow-doctype-decl plus external-entity feature set already used by the sibling /sec endpoints (XInclude also turned off). For XStream DomDriver and xlsx-streamer 2.0.0, whose parsers are not configurable (upgrading would clash with the pinned POI 3.x), a hardened SAXParserFactory pre-check rejects DOCTYPE before the library parses; next time prefer upgrading those libraries together with POI.
<!-- /harness-remediation -->

<!-- harness-remediation:path-traversal-base-dir -->
### path-traversal-base-dir — Resolve untrusted file names against a fixed base

FileUpload concatenated UPLOADED_FOLDER with the client-supplied MultipartFile original filename, and PathTraversal.getImgBase64 opened a raw request path. Both now use a resolve+normalize+startsWith(base) check (FileUpload.resolveUploadPath/sanitizeFileName; PathTraversal base = working dir with toRealPath re-check), and HttpUtils.imageIO accepts only http/https URLs so file: URLs cannot read local files. Resolve untrusted names against a fixed base and verify containment before any file I/O.
<!-- /harness-remediation -->

<!-- harness-remediation:ip-forge-forwarded-headers -->
### ip-forge-forwarded-headers — Do not trust client forwarding headers for client IP

IPForge.proxy trusted the client-controlled X-Real-IP header as the client IP, which is spoofable; it now returns request.getRemoteAddr() only (still HTML-escaped). Behind a reverse proxy, use the container's trusted-proxy support (server.forward-headers-strategy / Tomcat RemoteIpValve with internal-proxies) rather than reading forwarding headers in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:open-redirect-allowlist -->
### open-redirect-allowlist — Validate redirect targets with the shared helper

Redirect sinks in URLRedirect/URLWhiteList passed request params straight to sendRedirect/Location/redirect:. They now go through SecurityUtil.checkRedirectURL (new wrapper over the existing checkURL allowlist plus a strict same-origin path pattern) or checkURL, and the validated return value is the one redirected to; reject with 403 otherwise. Use these helpers for any new redirect.
<!-- /harness-remediation -->

<!-- harness-remediation:cors-origin-allowlist -->
### cors-origin-allowlist — Echo CORS origin only when allowlisted

Cors.vuls1/vuls2 reflected or wildcarded Access-Control-Allow-Origin (vuls1 also with credentials); now the origin is echoed only when SecurityUtil.checkURL accepts it (plus Vary: Origin), else the CORS headers are omitted. CustomCorsConfig now sets allowedOrigins to the same allowlist as @CrossOrigin so CustomCorsProcessor/SecurityUtil.checkURL decides; reuse SecurityUtil.checkURL for any new CORS endpoint.
<!-- /harness-remediation -->

<!-- harness-remediation:command-exec-argv -->
### command-exec-argv — Run commands with argv and an allowlist, no shell

Controllers built sh -c strings or passed request data to Runtime.exec, SpEL, Groovy and Nashorn load(). Fixes use ProcessBuilder argv without a shell (ls with --, curl with a validated host), a new SecurityUtil.allowedCommand allowlist for the cmd endpoints, SecurityUtil.checkURL plus a bound variable for jsurl, a no-resolver StandardEvaluationContext for SpEL (Spring 4.3 has no SimpleEvaluationContext), and a Groovy SecureASTCustomizer. RMI Server.main was left unchanged. Reuse SecurityUtil helpers for new endpoints that run commands.
<!-- /harness-remediation -->

<!-- harness-remediation:ssrf-validate-outbound -->
### ssrf-validate-outbound — Validate outbound URLs and disable redirects

HttpUtils sent attacker-controlled URLs straight to every HTTP client and followed redirects; it now validates once via SecurityUtil.checkSSRFWithoutRedirect (http/https, DNS-resolved IP vs. blockips plus loopback/link-local/site-local/ULA) and disables redirects on each client. Host parsing in SecurityUtil.gethost/isHttp and SSRFChecker.url2host is strict, whitelist matching in URLWhiteList uses exact or dot-suffix hosts, and Jdbc endpoints go through SecurityUtil.checkJdbcUrl with host allowlist joychou.security.jdbc.allowed.hosts; reuse these helpers for new outbound-request code.
<!-- /harness-remediation -->
