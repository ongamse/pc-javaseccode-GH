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
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;


public class SecurityUtil {

    private static final Pattern FILTER_PATTERN = Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
    private static final Set<String> COMMAND_ALLOWLIST = new HashSet<String>(
            Arrays.asList("whoami", "id", "date", "uname", "hostname", "pwd", "ls", "echo"));
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*$");
    private static final Pattern JDBC_DB_PATTERN = Pattern.compile("^/?[a-zA-Z0-9_.-]*$");
    private static final Set<String> JDBC_SAFE_PROPERTIES = new HashSet<String>(
            Arrays.asList("user", "password", "ssl", "sslmode", "sslconnection", "connecttimeout",
                    "logintimeout", "sockettimeout", "applicationname", "currentschema"));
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
     * Strictly parse an absolute http/https url and return its lower case host. The url is rejected
     * (null) when it contains backslashes, whitespace or control characters, is not parseable by
     * {@link java.net.URI}, does not use the http/https scheme with an authority ("http://") or has no host.
     * The host is the one {@link java.net.URI} sees, so userinfo / fragment / backslash tricks such as
     * <code>http://evil.com\@good.com</code> cannot make the check and the browser disagree.
     *
     * @param url url
     * @return lower case host, or null if the url is not a well formed http/https url
     */
    public static String parseHttpHost(String url) {
        if (url == null || !isHttp(url)) {
            return null;
        }
        for (int i = 0; i < url.length(); i++) {
            char ch = url.charAt(i);
            if (ch == '\\' || ch <= ' ' || ch == 0x7f) {
                return null;
            }
        }
        try {
            URI uri = new URI(url);
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                return null;
            }
            return host.toLowerCase();
        } catch (URISyntaxException e) {
            return null;
        }
    }


    /**
     * Validate a redirect target. Accepts either an http/https url whose host passes {@link #checkURL(String)}
     * or a same-origin absolute path (single leading "/", no "//", no backslash, no control characters).
     *
     * @param url untrusted redirect target
     * @return the original url if it is a safe redirect target, otherwise null
     */
    public static String checkRedirectURL(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        if (url.charAt(0) == '/') {
            if (url.startsWith("//")) {
                return null;
            }
            for (int i = 0; i < url.length(); i++) {
                char ch = url.charAt(i);
                if (ch == '\\' || ch <= ' ' || ch == 0x7f) {
                    return null;
                }
            }
            try {
                new URI(url);
            } catch (URISyntaxException e) {
                return null;
            }
            return url;
        }
        return checkURL(url);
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
            // 必须http/https，并且能被java.net.URI严格解析（拒绝反斜杠、空白和控制字符）
            String host = parseHttpHost(url);
            if (host == null) {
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
     * Check that a url may be requested on behalf of an untrusted caller. Only http/https is accepted and the
     * host must resolve to a public address (loopback, link-local/metadata, private ranges are rejected).
     * Callers must not follow redirects blindly.
     *
     * @param url The url that needs to check.
     * @return Safe url returns true. Dangerous url returns false.
     */
    public static boolean checkSSRFPublicUrl(String url) {
        return SSRFChecker.isSafeUrl(url);
    }


    /**
     * Validate a user supplied JDBC url before it reaches {@link java.sql.DriverManager}. The url must be
     * <code>jdbc:&lt;subProtocol&gt;://host[:port][/db][params]</code>, the host must be in the allowlist
     * and only harmless connection properties are accepted (no socket factory / class loading / logger
     * properties that can be abused for SSRF or RCE).
     *
     * @param jdbcUrl      the jdbc url
     * @param subProtocol  expected sub protocol, e.g. postgresql, db2
     * @param allowedHosts lower case host allowlist
     * @return true if the url is allowed
     */
    public static boolean checkJdbcUrl(String jdbcUrl, String subProtocol, Set<String> allowedHosts) {
        if (jdbcUrl == null || subProtocol == null || allowedHosts == null) {
            return false;
        }
        String prefix = "jdbc:" + subProtocol + "://";
        if (!jdbcUrl.toLowerCase().startsWith(prefix)) {
            return false;
        }
        String rest = jdbcUrl.substring(prefix.length());
        int end = 0;
        while (end < rest.length() && "/?;:".indexOf(rest.charAt(end)) < 0) {
            end++;
        }
        // authority is host[:port]; the port separator is handled below
        int authEnd = end;
        String host = rest.substring(0, authEnd);
        String remainder = rest.substring(authEnd);
        if (remainder.startsWith(":")) {
            int portEnd = 1;
            while (portEnd < remainder.length() && Character.isDigit(remainder.charAt(portEnd))) {
                portEnd++;
            }
            if (portEnd == 1) {
                return false;
            }
            remainder = remainder.substring(portEnd);
        }
        if (!HOST_PATTERN.matcher(host).matches() || !allowedHosts.contains(host.toLowerCase())) {
            return false;
        }
        String[] tokens = remainder.split("[?&;:]");
        if (!tokens[0].isEmpty() && !JDBC_DB_PATTERN.matcher(tokens[0]).matches()) {
            return false;
        }
        for (int i = 1; i < tokens.length; i++) {
            if (tokens[i].isEmpty()) {
                continue;
            }
            int eq = tokens[i].indexOf('=');
            String name = eq < 0 ? tokens[i] : tokens[i].substring(0, eq);
            if (!JDBC_SAFE_PROPERTIES.contains(name.toLowerCase())) {
                return false;
            }
        }
        return true;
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
     * Split a user supplied command line into an argv array without involving a shell.
     * The executable must be in COMMAND_ALLOWLIST and every argument must match FILTER_PATTERN,
     * so no shell metacharacters or arbitrary binaries can reach the process API.
     *
     * @param cmd command line, e.g. "ls -la /tmp"
     * @return argv array, or null if the command is not allowed
     */
    public static String[] safeCommand(String cmd) {
        if (cmd == null) {
            return null;
        }
        String trimmed = cmd.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String[] argv = trimmed.split("[ \\t]+");
        if (!COMMAND_ALLOWLIST.contains(argv[0])) {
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

    /**
     * Remove CR, LF (and other ISO control characters) from a value that will be placed into an
     * HTTP response header, to prevent HTTP header injection / response splitting.
     *
     * @param value untrusted header value
     * @return value without control characters, or null if value is null
     */
    public static String stripCRLF(String value) {
        if (value == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '\t' || !Character.isISOControl(ch)) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    public static void main(String[] args) {
    }

}