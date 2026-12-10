package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URLDecoder;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    private static final Set<String> POSTGRESQL_PROPS = new HashSet<String>(Arrays.asList(
            "user", "password", "ssl", "sslmode", "connecttimeout", "logintimeout",
            "sockettimeout", "applicationname", "currentschema", "readonly"));

    private static final Set<String> DB2_PROPS = new HashSet<String>(Arrays.asList(
            "user", "password", "currentschema", "connecttimeout", "logintimeout"));

    private static final Pattern DB_NAME = Pattern.compile("^[A-Za-z0-9_\\-]{1,64}$");

    private static final Pattern DB2_URL = Pattern.compile(
            "^jdbc:db2://([A-Za-z0-9.\\-]{1,253}):(\\d{1,5})/([A-Za-z0-9_\\-]{1,64})(?::([^:]*;))?$",
            Pattern.CASE_INSENSITIVE);

    /**
     * Hosts a client supplied JDBC url may point at (comma separated). Anything else is rejected.
     */
    @Value("${joychou.jdbc.allowed-hosts:localhost,127.0.0.1}")
    private String allowedHosts;

    private boolean isAllowedHost(String host) {
        if (host == null) {
            return false;
        }
        for (String allowed : allowedHosts.split(",")) {
            if (host.equalsIgnoreCase(allowed.trim())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidPort(int port) {
        return port == -1 || (port >= 1 && port <= 65535);
    }

    /**
     * Fail closed: only jdbc:postgresql://allowedHost[:port]/db?safeProp=value&amp;... is accepted.
     * Properties that load classes or open files/sockets (socketFactory, sslfactory,
     * loggerFile, authenticationPluginClassName, ...) are not in the allowlist.
     */
    private void validatePostgresqlUrl(String jdbcUrl) throws Exception {
        if (jdbcUrl == null || !jdbcUrl.regionMatches(true, 0, "jdbc:postgresql://", 0, 18)) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        URI uri = new URI(jdbcUrl.substring(5));
        if (!isAllowedHost(uri.getHost()) || !isValidPort(uri.getPort())
                || uri.getUserInfo() != null || uri.getFragment() != null) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String path = uri.getRawPath();
        if (path == null || path.length() < 1 || !DB_NAME.matcher(path.substring(1)).matches()) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String query = uri.getRawQuery();
        if (query != null) {
            for (String pair : query.split("&")) {
                String key = URLDecoder.decode(pair.split("=", 2)[0], "UTF-8").toLowerCase(Locale.ROOT);
                if (!POSTGRESQL_PROPS.contains(key)) {
                    throw new IllegalArgumentException("Illegal jdbc url");
                }
            }
        }
    }

    /**
     * Fail closed: only jdbc:db2://allowedHost:port/db[:safeProp=value;...] is accepted.
     */
    private void validateDb2Url(String jdbcUrl) {
        Matcher m = jdbcUrl == null ? null : DB2_URL.matcher(jdbcUrl);
        if (m == null || !m.matches() || !isAllowedHost(m.group(1))
                || !isValidPort(Integer.parseInt(m.group(2)))) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String props = m.group(4);
        if (props != null) {
            for (String pair : props.split(";")) {
                if (pair.isEmpty()) {
                    continue;
                }
                String key = pair.split("=", 2)[0].trim().toLowerCase(Locale.ROOT);
                if (!DB2_PROPS.contains(key)) {
                    throw new IllegalArgumentException("Illegal jdbc url");
                }
            }
        }
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        validatePostgresqlUrl(jdbcUrl);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        validateDb2Url(jdbcUrl);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
