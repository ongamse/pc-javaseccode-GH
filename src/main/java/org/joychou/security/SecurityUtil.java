package org.joychou.security;

import org.joychou.config.WebConfig;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.security.ssrf.SocketHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.regex.Pattern;


public class SecurityUtil {

    private static final Pattern FILTER_PATTERN = Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$");
    private static final Pattern JDBC_TARGET_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?/[a-zA-Z0-9_.-]+$");
    private static final java.util.Set<String> ALLOWED_COMMANDS = new java.util.HashSet<>(
            java.util.Arrays.asList("whoami", "id", "date", "hostname", "uname", "pwd", "ls"));
    private static final Pattern BASE64_PATTERN = Pattern.compile("^[A-Za-z0-9+/]*={0,2}$");
    private static final Pattern JSONP_CALLBACK_PATTERN = Pattern.compile("^[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*$");
    private static final Pattern HEADER_CONTROL_CHARS = Pattern.compile("[\\u0000-\\u0008\\u000A-\\u001F\\u007F]");
    private static Logger logger =LoggerFactory.getLogger(SecurityUtil.class);


    /**
     * HTML-encode untrusted data before it is reflected in a response body.
     *
     * @param input untrusted string, may be null
     * @return the encoded string, or null if input is null
     */
    public static String htmlEscape(String input) {
        return input == null ? null : HtmlUtils.htmlEscape(input);
    }


    /**
     * Remove CR, LF and other control characters (tab is kept) from untrusted data before it is
     * written to an HTTP response header, redirect Location or cookie value, preventing
     * header injection / response splitting.
     *
     * @param value untrusted header value, may be null
     * @return the sanitized value, or null if value is null
     */
    public static String sanitizeHeaderValue(String value) {
        return value == null ? null : HEADER_CONTROL_CHARS.matcher(value).replaceAll("");
    }


    /**
     * Return the request Origin only when it passes the project origin allowlist
     * ({@link #checkURL(String)}); the result is safe to echo in Access-Control-Allow-Origin.
     *
     * @param origin untrusted Origin request header, may be null
     * @return the allowlisted origin, or null if absent or not allowed (CORS headers must be omitted)
     */
    public static String safeCorsOrigin(String origin) {
        String checked = checkURL(origin);
        return checked == null ? null : sanitizeHeaderValue(checked);
    }


    /**
     * Check a JSONP callback name against a strict JavaScript identifier allowlist
     * (identifiers optionally joined by dots, at most 64 characters).
     *
     * @param callback untrusted callback name
     * @return the callback if valid, else null
     */
    public static String jsonpCallbackFilter(String callback) {
        if (callback == null || callback.length() > 64
                || !JSONP_CALLBACK_PATTERN.matcher(callback).matches()) {
            return null;
        }
        return callback;
    }


    /**
     * Decode untrusted Base64 input after bounding its size and checking its alphabet.
     *
     * @param input     untrusted Base64 (standard alphabet) string
     * @param maxLength maximum accepted length of the encoded string
     * @return decoded bytes
     * @throws IllegalArgumentException if the input is null, oversized or malformed
     */
    public static byte[] decodeBase64Bounded(String input, int maxLength) {
        if (input == null || input.isEmpty() || input.length() > maxLength
                || !BASE64_PATTERN.matcher(input).matches()) {
            throw new IllegalArgumentException("Invalid Base64 input");
        }
        return java.util.Base64.getDecoder().decode(input);
    }


    /**
     * Determine if the URL starts with HTTP.
     *
     * @param url url
     * @return true or false
     */
    public static boolean isHttp(String url) {
        return url.startsWith("http://") || url.startsWith("https://");
    }


    /**
     * Get http url host.
     *
     * @param url url
     * @return host
     */
    public static String gethost(String url) {
        try {
            URI uri = new URI(url);
            return uri.getHost().toLowerCase();
        } catch (URISyntaxException e) {
            return "";
        }
    }


    /**
     * Check that an untrusted URL may be fetched server-side: it must be http/https and its
     * host must resolve to a non-internal address (see {@link SSRFChecker#isInternalIpByUrl}).
     * Callers must not follow redirects automatically (or must re-check each hop).
     *
     * @param url untrusted url
     * @return true if the url is safe to request
     */
    public static boolean isSafeHttpUrl(String url) {
        return url != null && isHttp(url) && checkSSRFWithoutRedirect(url);
    }


    /**
     * Validate an untrusted JDBC URL of the form <code>jdbc:&lt;subprotocol&gt;://host[:port]/database</code>.
     * Driver properties (query string, <code>;</code> or <code>=</code> suffixes) are rejected and the
     * host must not resolve to an internal address.
     *
     * @param jdbcUrl     untrusted jdbc url
     * @param subprotocol expected subprotocol, e.g. postgresql or db2
     * @return true if the url is acceptable
     */
    public static boolean isSafeJdbcUrl(String jdbcUrl, String subprotocol) {
        String prefix = "jdbc:" + subprotocol + "://";
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix)) {
            return false;
        }
        String rest = jdbcUrl.substring(prefix.length());
        if (!JDBC_TARGET_PATTERN.matcher(rest).matches()) {
            return false;
        }
        return isSafeHttpUrl("http://" + rest);
    }


    /**
     * 同时支持一级域名和多级域名，相关配置在resources目录下url/url_safe_domain.xml文件。
     * 优先判断黑名单，如果满足黑名单return null。
     *
     * @param url the url need to check
     * @return Safe url returns original url; Illegal url returns null;
     */
    public static String checkURL(String url) {

        if (null == url){
            return null;
        }

        ArrayList<String> safeDomains = WebConfig.getSafeDomains();
        ArrayList<String> blockDomains = WebConfig.getBlockDomains();

        try {
            String host = gethost(url);

            // 必须http/https
            if (!isHttp(url)) {
                return null;
            }

            // 如果满足黑名单返回null
            if (blockDomains.contains(host)){
                return null;
            }
            for(String blockDomain: blockDomains) {
                if(host.endsWith("." + blockDomain)) {
                    return null;
                }
            }

            // 支持多级域名
            if (safeDomains.contains(host)){
                return url;
            }

            // 支持一级域名
            for(String safedomain: safeDomains) {
                if(host.endsWith("." + safedomain)) {
                    return url;
                }
            }
            return null;
        } catch (NullPointerException e) {
            logger.error(e.toString());
            return null;
        }
    }


    /**
     * Validate an untrusted redirect destination. Only a same-site absolute path (single leading
     * slash) or an http(s) URL whose host is allowed by {@link #checkURL(String)} is accepted.
     * Backslashes, control characters, whitespace, user-info and scheme-relative (<code>//</code>)
     * forms are rejected.
     *
     * @param url untrusted redirect destination
     * @return the url if it is safe to redirect to, else null
     */
    public static String safeRedirectUrl(String url) {
        URI uri = parseRedirectUri(url);
        if (uri == null) {
            return null;
        }
        if (url.startsWith("/")) {
            return (!url.startsWith("//") && uri.getScheme() == null && uri.getAuthority() == null) ? url : null;
        }
        if (uri.getUserInfo() != null || uri.getHost() == null || checkURL(url) == null) {
            return null;
        }
        return url;
    }


    /**
     * Validate an untrusted absolute http(s) redirect destination against an exact host allowlist
     * (the host is parsed with {@link java.net.URI} and compared with equals, case-insensitively).
     *
     * @param url          untrusted redirect destination
     * @param allowedHosts exact host names that may be redirected to
     * @return the url if it is safe to redirect to, else null
     */
    public static String safeRedirectUrl(String url, java.util.Collection<String> allowedHosts) {
        URI uri = parseRedirectUri(url);
        if (uri == null || !isHttp(url) || uri.getUserInfo() != null || uri.getHost() == null) {
            return null;
        }
        String host = uri.getHost().toLowerCase();
        for (String allowed : allowedHosts) {
            if (host.equals(allowed.toLowerCase())) {
                return url;
            }
        }
        return null;
    }


    private static URI parseRedirectUri(String url) {
        if (url == null || url.isEmpty() || url.length() > 2048) {
            return null;
        }
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c == 0x7F || c == '\\') {
                return null;
            }
        }
        try {
            return new URI(url);
        } catch (URISyntaxException e) {
            return null;
        }
    }


    /**
     * 通过自定义白名单域名处理SSRF漏洞。如果URL范围收敛，强烈建议使用该方案。
     * 这是最简单也最有效的修复方式。因为SSRF都是发起URL请求时造成，大多数场景是图片场景，一般图片的域名都是CDN或者OSS等，所以限定域名白名单即可完成SSRF漏洞修复。
     *
     * @author JoyChou @ 2020-03-30
     * @param url 需要校验的url
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean checkSSRFByWhitehosts(String url) {
        return SSRFChecker.checkURLFckSSRF(url);
    }


    /**
     * 解析URL的IP，判断IP是否是内网IP。如果有重定向跳转，循环解析重定向跳转的IP。不建议使用该方案。
     *
     * 存在的问题：
     *   1、会主动发起请求，可能会有性能问题
     *   2、设置重定向跳转为第一次302不跳转，第二次302跳转到内网IP 即可绕过该防御方案
     *   3、TTL设置为0会被绕过
     *
     * @param url check的url
     * @return 安全返回true，危险返回false
     */
    @Deprecated
    public static boolean checkSSRF(String url) {
        int checkTimes = 10;
        return SSRFChecker.checkSSRF(url, checkTimes);
    }


    /**
     * 不能使用白名单的情况下建议使用该方案。前提是禁用重定向并且TTL默认不为0。
     *
     * 存在问题：
     *  1、TTL为0会被绕过
     *  2、使用重定向可绕过
     *
     * @param url The url that needs to check.
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean checkSSRFWithoutRedirect(String url) {
        if(url == null) {
            return false;
        }
        return !SSRFChecker.isInternalIpByUrl(url);
    }

    /**
     * Check ssrf by hook socket. Start socket hook.
     *
     * @author liergou @ 2020-04-04 02:15
     */
    public static void startSSRFHook() throws IOException {
        SocketHook.startHook();
    }

    /**
     * Close socket hook.
     *
     * @author liergou @ 2020-04-04 02:15
     **/
    public static void stopSSRFHook(){
        SocketHook.stopHook();
    }



    /**
     * Filter file path to prevent path traversal vulns.
     *
     * @param filepath file path
     * @return illegal file path return null
     */
    public static String pathFilter(String filepath) {
        String temp = filepath;

        // use while to sovle multi urlencode
        while (temp.indexOf('%') != -1) {
            try {
                temp = URLDecoder.decode(temp, "utf-8");
            } catch (UnsupportedEncodingException e) {
                logger.info("Unsupported encoding exception: " + filepath);
                return null;
            } catch (Exception e) {
                logger.info(e.toString());
                return null;
            }
        }

        if (temp.contains("..") || temp.charAt(0) == '/') {
            return null;
        }

        return filepath;
    }


    public static String cmdFilter(String input) {
        if (!FILTER_PATTERN.matcher(input).matches()) {
            return null;
        }

        return input;
    }


    /**
     * Parse an untrusted command line into an argv array that is safe to pass to
     * {@link ProcessBuilder} (never through a shell). The executable must be one of
     * the allowlisted read-only commands and every argument must match the strict
     * filter pattern.
     *
     * @param cmd untrusted command line
     * @return argv array, or null if the command or any argument is not allowed
     */
    public static String[] safeCommandArgv(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) {
            return null;
        }
        String[] argv = cmd.trim().split("\\s+");
        if (!ALLOWED_COMMANDS.contains(argv[0])) {
            return null;
        }
        for (int i = 1; i < argv.length; i++) {
            if (!FILTER_PATTERN.matcher(argv[i]).matches()) {
                return null;
            }
        }
        return argv;
    }


    /**
     * Validate an untrusted host[:port] value before it is used as a command argument.
     *
     * @param host host header value
     * @return the host if it is a plain hostname or IPv4 address with optional port, else null
     */
    public static String hostFilter(String host) {
        if (host == null || !HOST_PATTERN.matcher(host).matches()) {
            return null;
        }
        return host;
    }


    /**
     * 过滤mybatis中order by不能用#的情况。
     * 严格限制用户输入只能包含<code>a-zA-Z0-9_-.</code>字符。
     *
     * @param sql sql
     * @return 安全sql，否则返回null
     */
    public static String sqlFilter(String sql) {
        if (!FILTER_PATTERN.matcher(sql).matches()) {
            return null;
        }
        return sql;
    }

    /**
     * 将非<code>0-9a-zA-Z/-.</code>的字符替换为空
     *
     * @param str 字符串
     * @return 被过滤的字符串
     */
    public static String replaceSpecialStr(String str) {
        StringBuilder sb = new StringBuilder();
        str = str.toLowerCase();
        for(int i = 0; i < str.length(); i++) {
            char ch = str.charAt(i);
            // 如果是0-9
            if (ch >= 48 && ch <= 57 ){
                sb.append(ch);
            }
            // 如果是a-z
            else if(ch >= 97 && ch <= 122) {
                sb.append(ch);
            }
            else if(ch == '/' || ch == '.' || ch == '-'){
                sb.append(ch);
            }
        }

        return sb.toString();
    }

    public static void main(String[] args) {
    }

}