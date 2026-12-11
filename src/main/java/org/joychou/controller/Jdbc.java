package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URISyntaxException;
import java.sql.DriverManager;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "jdbc:postgresql:");
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Only allow a plain jdbc url for the expected driver that points to a non-internal host.
     * Connection properties (query string / ';' / '=') are rejected because drivers use them to
     * load arbitrary classes or files (socketFactory, loggerFile, ...).
     */
    private static void checkJdbcUrl(String jdbcUrl, String prefix) {
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix + "//")
                || jdbcUrl.indexOf('?') >= 0 || jdbcUrl.indexOf(';') >= 0
                || jdbcUrl.indexOf('=') >= 0 || jdbcUrl.indexOf('&') >= 0) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String host;
        try {
            host = new URI(jdbcUrl.substring("jdbc:".length())).getHost();
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        if (SSRFChecker.isInternalHost(host)) {
            throw new IllegalArgumentException("Illegal jdbc url host");
        }
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "jdbc:db2:");
        DriverManager.getConnection(jdbcUrl);
    }
}
