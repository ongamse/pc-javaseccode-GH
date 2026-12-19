package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * The only connection properties that may be given in a PostgreSQL JDBC url. Properties such as
     * socketFactory, sslfactory, loggerFile or authenticationPluginClassName load classes or write
     * files and must never be controlled by the caller.
     */
    private static final Set<String> PG_ALLOWED_PARAMS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("ssl", "sslmode", "connectTimeout", "loginTimeout",
                    "socketTimeout", "applicationName")));

    /**
     * Validate an untrusted JDBC url: only the expected driver scheme, one literal host which is not
     * an internal address, and no (or only allowlisted) driver properties.
     *
     * @param jdbcUrl   the decoded jdbc url
     * @param subprotocol postgresql or db2
     * @throws IllegalArgumentException if the url is not allowed
     */
    private static void checkJdbcUrl(String jdbcUrl, String subprotocol) {
        String prefix = "jdbc:" + subprotocol + "://";
        if (null == jdbcUrl || !jdbcUrl.regionMatches(true, 0, prefix, 0, prefix.length())) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        URI uri;
        try {
            uri = new URI(jdbcUrl.substring("jdbc:".length()));
        } catch (Exception e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String host = uri.getHost();
        if (null == host || null != uri.getUserInfo() || null != uri.getFragment()) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String ip = SSRFChecker.host2ip(host);
        if (ip.isEmpty() || SSRFChecker.isInternalIp(ip)) {
            throw new IllegalArgumentException("Illegal jdbc host");
        }
        String path = null == uri.getRawPath() ? "" : uri.getRawPath();
        // db2 appends properties as /db:key=value; and postgresql uses ?key=value, so a database name
        // must be a plain identifier.
        if (!path.matches("(/[A-Za-z0-9_.-]*)?")) {
            throw new IllegalArgumentException("Illegal jdbc database");
        }
        String query = uri.getRawQuery();
        if (null != query) {
            if (!"postgresql".equals(subprotocol)) {
                throw new IllegalArgumentException("Illegal jdbc parameters");
            }
            for (String param : query.split("&")) {
                String name = param.split("=", 2)[0];
                if (!PG_ALLOWED_PARAMS.contains(name)) {
                    throw new IllegalArgumentException("Illegal jdbc parameter");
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
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "postgresql");
        try (Connection ignored = DriverManager.getConnection(jdbcUrl)) {
            log.info("connected");
        }
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "db2");
        try (Connection ignored = DriverManager.getConnection(jdbcUrl)) {
            log.info("connected");
        }
    }
}
