# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:9TuRXFz9V4SgNxcFfIDsLx -->
### 9TuRXFz9V4SgNxcFfIDsLx — Allowlist deserialization types

Untrusted data reached plain ObjectInputStream, a denylist-only AntObjectInputStream, a default XStream, and a default snakeyaml Yaml. Fixed with an exact-class allowlist in AntObjectInputStream.resolveClass (now used by both rememberMe endpoints), XStream security framework allowlist (NoTypePermission + allowTypes) in XStreamRce, and SafeConstructor in Rce.yarm; extend the allowlists explicitly rather than reverting to denylists.
<!-- /harness-remediation -->

<!-- harness-remediation:D5EBmhI64agCI2tMQASpjL -->
### D5EBmhI64agCI2tMQASpjL — No plaintext credentials in config

application.properties committed the MySQL password and a cloud access-key secret in plaintext; replaced with Spring ${JSC_DB_PASSWORD} and ${JSC_ACCESS_KEY_SECRET:} env placeholders (SQLI.java still reads spring.datasource.password via @Value). Never commit credentials to application.properties; supply via environment and rotate the exposed values.
<!-- /harness-remediation -->

<!-- harness-remediation:EPCyf0-N3RXtQRRrywK94P -->
### EPCyf0-N3RXtQRRrywK94P — Never use request data as a Velocity template

SSTI.velocity passed the request 'template' parameter as Velocity template source to Velocity.evaluate. It now evaluates a constant template (FIXED_TEMPLATE) and exposes user input only as the context variable $userInput, which Velocity does not re-parse. Never pass request data as the template argument of Velocity.evaluate.
<!-- /harness-remediation -->

<!-- harness-remediation:IasQwnrcUj554wZV8Fpzps -->
### IasQwnrcUj554wZV8Fpzps — Escape request-derived output

Controllers returned request-derived strings (headers, cookies, params, command/XML output) via @ResponseBody with the default text/html type. Added WebUtils.escapeHtml (Spring HtmlUtils) and applied it at those returns; JSONP callbacks are now validated against a JS identifier-path regex in WebUtils.isValidJsonpCallback (used by json2Jsonp and the fastjson JSONPObject path) instead of HTML-escaping; login.html only follows same-origin redirectUrl values. Use these helpers for any new string-returning endpoint.
<!-- /harness-remediation -->

<!-- harness-remediation:KIhmKilariFK8-L23jMC98 -->
### KIhmKilariFK8-L23jMC98 — Authorize per-user lookups against the principal

SQLI endpoints looked up user rows by a request-supplied username/id with no ownership check; added SQLI.requireOwnerOrAdmin() using SecurityContextHolder (Spring Security, already configured with form login and ROLE_ADMIN) to allow only the authenticated user themself or ROLE_ADMIN, throwing AccessDeniedException (403) otherwise. New endpoints that return per-user data by an identifier should authorize against the authenticated principal the same way.
<!-- /harness-remediation -->

<!-- harness-remediation:Okl8GtVopGlT2RgaaIAwyK -->
### Okl8GtVopGlT2RgaaIAwyK — Reject CR/LF in response headers

Request-derived values (Origin header, test1/test2 params, redirect url, download filename) were placed straight into response headers, allowing CR/LF header injection. Added WebUtils.isSafeHeaderValue (rejects control chars, Unicode line separators and %0d/%0a) and each header sink now returns 400 instead of echoing such values; call it before any response.setHeader/addHeader with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PE6tioYvlHHDl3ttC3tICg -->
### PE6tioYvlHHDl3ttC3tICg — Bind SQL parameters

SQLI.java built SQL by concatenation (Statement / prepareStatement on a concatenated string) and UserMapper used MyBatis ${} (annotation, LIKE, ORDER BY). Fixed with bound ? / #{} parameters, concat('%', #{_parameter}, '%') for LIKE, and an XML <choose> allowlist (id, username) for ORDER BY since column names cannot be bound; never use ${} with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PrigDTs0_ydWQbP0MVTLZF -->
### PrigDTs0_ydWQbP0MVTLZF — Harden every XML parser

XXE.java *vuln endpoints parsed request bodies with default-configured XML parsers; applied the same disallow-doctype-decl / external-general-entities / external-parameter-entities features already used by the sibling *Sec endpoints (XInclude turned off). XStreamRce now pre-parses with a hardened DocumentBuilderFactory and feeds the DOM to XStream via DomReader; xlsx-streamer bumped to 2.1.0 (the version the class comment names as the XXE fix) since StreamingReader exposes no parser hardening. Next time, build every XML parser from a hardened factory.
<!-- /harness-remediation -->

<!-- harness-remediation:Pume8qY5D8LUn5sm8O-Owx -->
### Pume8qY5D8LUn5sm8O-Owx — Confine user-controlled file paths

Upload and file-read endpoints concatenated user-supplied names/paths onto /tmp/ or used them raw. FileUpload now uses sanitizeFileName (last segment only) plus resolveInUploadFolder (normalize + startsWith base) for every write/delete, and PathTraversal.getImgBase64 resolves against user.dir with toRealPath and a startsWith check; HttpUtils.imageIO only accepts http/https URLs. Route any new user-controlled file path through these confinement checks.
<!-- /harness-remediation -->

<!-- harness-remediation:T5TMQknWC9sT2Xz6FHBjAc -->
### T5TMQknWC9sT2Xz6FHBjAc — Do not trust forwarding headers for client IP

IPForge.proxy trusted the client-controlled X-Real-IP header as the client IP; it now uses request.getRemoteAddr() only (still HTML-escaped via WebUtils.escapeHtml). Behind a reverse proxy, configure the container's trusted-proxy handling (server.forward-headers-strategy / RemoteIpValve) rather than reading forwarding headers in code.
<!-- /harness-remediation -->

<!-- harness-remediation:rsB-gCiajYBkdDyVJDU_fd -->
### rsB-gCiajYBkdDyVJDU_fd — Whitelist origins before reflecting with credentials

CORS endpoints reflected the request Origin with Access-Control-Allow-Credentials:true and CustomCorsConfig left allowedOrigins at the permit-all default while allowing credentials. Origins are now gated by SecurityUtil.checkURL (headers omitted otherwise, and not set at all when Origin is absent) and CustomCorsConfig uses an explicit allowedOrigins list; always whitelist before reflecting Origin with credentials.
<!-- /harness-remediation -->

<!-- harness-remediation:sF7MAcYEJzJfmWXho2GTa3 -->
### sF7MAcYEJzJfmWXho2GTa3 — Avoid shell, SpEL and script execution of request data

Request data reached sh -c, Runtime.exec, SpEL getValue(), Nashorn load(), GroovyShell and the Tomcat memshell filter. Commands now run via ProcessBuilder argv with no shell and an allowlist/regex (SecurityUtil.cmdFilter, HOST_PATTERN, Rce.toAllowedArgv); SpEL uses a restricted StandardEvaluationContext (Spring 4.3.6 lacks SimpleEvaluationContext); the script/Groovy endpoints and the memshell command handler are disabled because they are code-execution by design; the RMI registry is bound to loopback.
<!-- /harness-remediation -->

<!-- harness-remediation:tN6VEEO_NcqeTH-xWZ-76H -->
### tN6VEEO_NcqeTH-xWZ-76H — Check outbound URLs against SSRF rules

HttpUtils helpers, SSRF.openStream and Jdbc connected to user-supplied URLs with no destination check. Added SSRFChecker.isSafeHttpUrl / isSafeHost / isSafeJdbcUrl (http/https only, URL and URI hosts must agree, every DNS-resolved address must be public: loopback, link-local/metadata, site-local, any-local, multicast and the configured blockips are rejected, fail closed) and call it before every outbound request in HttpUtils; redirects are disabled on each client so a public host cannot bounce to an internal one. New outbound-request helpers here must call SSRFChecker.isSafeHttpUrl first and n
<!-- /harness-remediation -->
