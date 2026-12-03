package org.joychou.security;

import org.joychou.config.WebConfig;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.security.ssrf.SocketHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


public class SecurityUtil {

    private static final Pattern FILTER_PATTERN = Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
    private static final Pattern HEADER_UNSAFE_CHARS = Pattern.compile("[\\r\\n\\u0000]");
    private static final Pattern JDBC_URL_PATTERN =
            Pattern.compile("^jdbc:(postgresql|db2)://([A-Za-z0-9][A-Za-z0-9.-]{0,252})(:[0-9]{1,5})?/[A-Za-z0-9_]{1,63}$");
    private static Logger logger = LoggerFactory.getLogger(SecurityUtil.class);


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
     * Remove CR, LF and NUL from a value before it is written into an HTTP response header,
     * so attacker-controlled data cannot split the response (CWE-113).
     *
     * @param value untrusted header value
     * @return the value without CR/LF/NUL; null stays null
     */
    public static String sanitizeHeaderValue(String value) {
        if (value == null) {
            return null;
        }
        return HEADER_UNSAFE_CHARS.matcher(value).replaceAll("");
    }


    /**
     * Validate a CORS request Origin against the configured domain allowlist (see {@link #checkURL(String)}).
     * The value must be a bare http/https origin (<code>scheme://host[:port]</code>): it is parsed with
     * {@link java.net.URI} and must not carry user info, path, query or fragment, so the returned value
     * is exactly the origin that was verified and is safe to echo in Access-Control-Allow-Origin.
     *
     * @param origin untrusted value of the Origin request header
     * @return the original origin when allowed; null otherwise (including null and the literal "null")
     */
    public static String checkCorsOrigin(String origin) {
        if (origin == null) {
            return null;
        }
        try {
            URI uri = new URI(origin);
            if (uri.getHost() == null || uri.getRawUserInfo() != null
                    || uri.getRawQuery() != null || uri.getRawFragment() != null) {
                return null;
            }
            String path = uri.getRawPath();
            if (path != null && !path.isEmpty()) {
                return null;
            }
        } catch (URISyntaxException e) {
            return null;
        }
        return checkURL(origin);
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
            String host = uri.getHost();
            return host == null ? "" : host.toLowerCase();
        } catch (URISyntaxException e) {
            return "";
        }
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
     * Validate an untrusted redirect target (CWE-601). Accepted targets are:
     * <ul>
     *   <li>a same-origin absolute path (<code>/a/b?x=1</code>), without scheme or authority;
     *       <code>//host</code> and backslash forms are rejected;</li>
     *   <li>an absolute http/https url that passes {@link #checkURL(String)} (configured host allowlist).</li>
     * </ul>
     * The target is parsed with {@link java.net.URI}, which rejects control characters, spaces,
     * backslashes and braces, so the checked string is exactly what the redirect will use.
     *
     * @param url untrusted redirect target
     * @return the original url when safe; null otherwise
     */
    public static String checkRedirectURL(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        try {
            URI uri = new URI(url);
            if (uri.getScheme() == null && uri.getRawAuthority() == null) {
                String path = uri.getRawPath();
                if (path != null && path.startsWith("/") && !path.startsWith("//")
                        && !url.startsWith("//")) {
                    return url;
                }
                return null;
            }
        } catch (URISyntaxException e) {
            return null;
        }
        return checkURL(url);
    }


    /**
     * Validate an absolute http/https redirect target against a caller supplied domain allowlist.
     * The host is taken from {@link java.net.URI} (strict parser); it must be a subdomain of an
     * allowed domain (<code>host.endsWith("." + domain)</code>); the bare domain itself is not accepted.
     *
     * @param url            untrusted redirect target
     * @param allowedDomains allowed domains
     * @return the original url when safe; null otherwise
     */
    public static String checkRedirectURL(String url, Iterable<String> allowedDomains) {
        if (url == null || !isHttp(url)) {
            return null;
        }
        String host = gethost(url);
        if (host.isEmpty()) {
            return null;
        }
        for (String domain : allowedDomains) {
            if (host.endsWith("." + domain)) {
                return url;
            }
        }
        return null;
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
     * Only plain <code>jdbc:postgresql://host[:port]/db</code> and <code>jdbc:db2://host[:port]/db</code>
     * urls are accepted. Connection properties (query string, <code>:key=value;</code> suffix) are rejected
     * because they can load arbitrary classes / files, and the host must not resolve to an internal address.
     *
     * @param jdbcUrl user supplied jdbc url
     * @return Safe url returns original url; Illegal url returns null.
     */
    public static String checkJdbcUrl(String jdbcUrl) {
        if (jdbcUrl == null) {
            return null;
        }
        Matcher m = JDBC_URL_PATTERN.matcher(jdbcUrl);
        if (!m.matches()) {
            return null;
        }
        if (SSRFChecker.isInternalIpByUrl("http://" + m.group(2) + "/")) {
            return null;
        }
        return jdbcUrl;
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
     * Commands that may be run on behalf of a remote caller.
     */
    private static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("whoami", "id", "pwd", "date", "uname", "hostname", "ls")));

    /**
     * Split a user supplied command line into an argv array that can be passed to
     * ProcessBuilder / Runtime.exec(String[]) without a shell. The program must be on the
     * allowlist and every token must pass {@link #cmdFilter(String)}.
     *
     * @param cmd user supplied command line
     * @return argv array, or null when the command is not allowed
     */
    public static String[] allowedCommandArgs(String cmd) {
        if (cmd == null) {
            return null;
        }
        String trimmed = cmd.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String[] args = trimmed.split("\\s+");
        if (!ALLOWED_COMMANDS.contains(args[0])) {
            return null;
        }
        for (String arg : args) {
            if (cmdFilter(arg) == null) {
                return null;
            }
        }
        return args;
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