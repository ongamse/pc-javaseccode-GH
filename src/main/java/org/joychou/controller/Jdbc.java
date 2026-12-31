package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    // //host[:port][/database] with a conservative character set.
    private static final Pattern JDBC_SAFE_PATTERN = Pattern.compile("^//[A-Za-z0-9.\\-]+(:[0-9]{1,5})?(/[A-Za-z0-9_.\\-]*)?$");

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b, StandardCharsets.UTF_8), "jdbc:postgresql:");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b, StandardCharsets.UTF_8), "jdbc:db2:");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Validate an untrusted JDBC url: it must use the expected driver scheme, point to a public host
     * (no loopback/internal/metadata addresses) and must not carry driver properties that can load
     * remote classes or files (socketFactory, sslfactory, loggerFile, ... ).
     *
     * @throws IllegalArgumentException if the url is not allowed
     */
    private static String checkJdbcUrl(String jdbcUrl, String scheme) {
        if (jdbcUrl == null || !jdbcUrl.toLowerCase(Locale.ROOT).startsWith(scheme)) {
            throw new IllegalArgumentException("Illegal jdbc url scheme");
        }
        // "jdbc:postgresql://host:port/db?params" -> map to an http url so host/address checks can be reused.
        String rest = jdbcUrl.substring(scheme.length());
        if (!rest.startsWith("//") || !JDBC_SAFE_PATTERN.matcher(rest).matches()) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String host;
        try {
            host = new URI("http:" + rest).getHost();
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        if (host == null || !SSRFChecker.isSafeHost(host)) {
            throw new IllegalArgumentException("Illegal jdbc url host");
        }
        // Reject driver properties entirely: they are the vector for class loading / file access.
        if (rest.indexOf('?') != -1 || rest.indexOf(';') != -1 || rest.indexOf('&') != -1) {
            throw new IllegalArgumentException("Illegal jdbc url properties");
        }
        return jdbcUrl;
    }
}
