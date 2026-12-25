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
    private static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("whoami", "id", "date", "hostname", "uname", "pwd", "ls")));
    private static Logger logger = LoggerFactory.getLogger(SecurityUtil.class);


    /**
     * Determine if the URL starts with HTTP.
     *
     * @param url url
     * @return true or false
     */
    public static boolean isHttp(String url) {
        return url != null && (url.startsWith("http://") || url.startsWith("https://"));
    }


    /**
     * Get http url host.
     *
     * @param url url
     * @return host, or empty string if the url is malformed or has no host
     */
    public static String gethost(String url) {
        try {
            URI uri = new URI(url);
            String host = uri.getHost();
            return host == null ? "" : host.toLowerCase();
        } catch (URISyntaxException | NullPointerException e) {
            return "";
        }
    }


    /**
     * Strictly parse an absolute http(s) url with {@link java.net.URI}. Anything the strict parser rejects
     * (backslash, spaces, CR/LF and other control characters) is refused, so the host that is validated is the
     * host a browser will be sent to. Urls without a host or with userinfo (<code>http://a@b</code>) are refused.
     *
     * @param url url
     * @return the parsed url in ASCII form, or null if it is not a plain absolute http(s) url
     */
    public static String strictHttpUrl(String url) {
        if (!isHttp(url)) {
            return null;
        }
        try {
            URI uri = new URI(url);
            if (uri.getHost() == null || uri.getRawUserInfo() != null) {
                return null;
            }
            return uri.toASCIIString();
        } catch (URISyntaxException e) {
            return null;
        }
    }


    /**
     * Validate a redirect target. Only a same-site absolute path (<code>/a/b</code>) or an absolute http(s) url
     * whose host is in the safe domain list ({@link #checkURL(String)}) is accepted.
     * Protocol-relative (<code>//host</code>), backslash and control character tricks are refused.
     *
     * @param url redirect target supplied by a client
     * @return the url to redirect to if it is safe, otherwise null
     */
    public static String checkRedirectURL(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }

        if (url.startsWith("/")) {
            if (url.startsWith("//")) {
                return null;
            }
            try {
                URI uri = new URI(url);
                if (uri.getScheme() != null || uri.getRawAuthority() != null) {
                    return null;
                }
                return uri.toASCIIString();
            } catch (URISyntaxException e) {
                return null;
            }
        }

        String strict = strictHttpUrl(url);
        if (strict == null || checkURL(strict) == null) {
            return null;
        }
        return strict;
    }


    /**
     * Validate a JDBC url supplied by a client before it is passed to the driver.
     * Only <code>jdbc:&lt;subprotocol&gt;://host[:port][/database]</code> is accepted. Connection
     * properties (<code>?a=b</code>, <code>:a=b;</code>, <code>;a=b</code>, ...) are rejected, which
     * blocks dangerous options such as autoDeserialize, allowLoadLocalInfile, socketFactory,
     * sslfactory, init=, clientRerouteServerListJNDIName and similar gadget-loading properties.
     * The host must be a plain host name or IPv4 address that does not resolve to an internal address.
     *
     * @param jdbcUrl     the jdbc url to check
     * @param subprotocol allowed jdbc subprotocol, e.g. <code>postgresql</code> or <code>db2</code>
     * @return the original url if it is safe, otherwise null
     */
    public static String checkJdbcURL(String jdbcUrl, String subprotocol) {
        if (jdbcUrl == null || subprotocol == null) {
            return null;
        }

        Matcher m = Pattern.compile("^jdbc:" + Pattern.quote(subprotocol)
                + "://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?(?:/([A-Za-z0-9_.-]{1,128}))?$").matcher(jdbcUrl);
        if (!m.matches()) {
            return null;
        }

        String host = m.group(1);
        if (host.startsWith(".") || host.startsWith("-") || SSRFChecker.isInternalIpByUrl("http://" + host)) {
            return null;
        }
        return jdbcUrl;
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
        if (input == null || !FILTER_PATTERN.matcher(input).matches()) {
            return null;
        }

        return input;
    }


    /**
     * Split a command line into an argv array for ProcessBuilder (no shell).
     * The program name must be in the allowlist and every argument must match
     * <code>[a-zA-Z0-9_/.-]+</code>.
     *
     * @param cmd command line, e.g. "ls -la /tmp"
     * @return argv array, or null if the command is not allowed
     */
    public static String[] cmdArgvFilter(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) {
            return null;
        }
        String[] argv = cmd.trim().split("\\s+");
        if (!ALLOWED_COMMANDS.contains(argv[0])) {
            return null;
        }
        for (String arg : argv) {
            if (cmdFilter(arg) == null) {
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
     * Remove CR, LF and all other control characters so that a client supplied value
     * cannot split the HTTP response (CWE-113) when it is written into a response header.
     *
     * @param value untrusted header value
     * @return the value without control characters; null if the input is null
     */
    public static String sanitizeHeaderValue(String value) {
        if (value == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch >= 0x20 && ch != 0x7f) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    public static void main(String[] args) {
    }

}