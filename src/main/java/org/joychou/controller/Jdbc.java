package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.sql.DriverManager;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * Validate a user supplied jdbc url before it is used to open a connection: it must use the expected
     * driver prefix, carry no connection properties (they can load classes or open other sockets) and the
     * target host must resolve only to public addresses.
     */
    private static String checkJdbcUrl(String jdbcUrl, String prefix) {
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix)
                || jdbcUrl.indexOf('?') != -1 || jdbcUrl.indexOf(';') != -1
                || jdbcUrl.indexOf(',') != -1 || jdbcUrl.indexOf('&') != -1) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        try {
            // "jdbc:" is removed so that the rest is a hierarchical uri, e.g. postgresql://host:5432/db
            String host = new URI(jdbcUrl.substring("jdbc:".length())).getHost();
            if (!SSRFChecker.isSafeHost(host)) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, "jdbc:postgresql://"));
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, "jdbc:db2://"));
    }
}
