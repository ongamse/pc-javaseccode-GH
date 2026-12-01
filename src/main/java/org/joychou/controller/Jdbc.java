package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    private static final int MAX_B64_LENGTH = 1024;

    // Only plain host[:port]/database URLs; no query string or driver properties
    // (e.g. socketFactory, loggerFile, clientRerouteServerListJNDIName).
    private static final Pattern POSTGRESQL_URL =
            Pattern.compile("^jdbc:postgresql://([A-Za-z0-9.\\-]{1,253})(:[0-9]{1,5})?/[A-Za-z0-9_\\-]{1,63}$");
    private static final Pattern DB2_URL =
            Pattern.compile("^jdbc:db2://([A-Za-z0-9.\\-]{1,253}):[0-9]{1,5}/[A-Za-z0-9_\\-]{1,63}$");

    /**
     * Bound the Base64 input, decode it strictly and validate the result against an allowlist pattern.
     */
    private static String decodeJdbcUrl(String jdbcUrlBase64, Pattern allowed) {
        if (jdbcUrlBase64 == null || jdbcUrlBase64.length() > MAX_B64_LENGTH) {
            throw new IllegalArgumentException("Invalid jdbcUrlBase64");
        }
        byte[] b = Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        Matcher m = allowed.matcher(jdbcUrl);
        if (!m.matches()) {
            throw new IllegalArgumentException("Invalid jdbc url");
        }
        // The database host must resolve to a public address (no loopback/private/metadata targets).
        if (!SSRFChecker.isSafeHost(m.group(1))) {
            throw new IllegalArgumentException("Illegal jdbc host");
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = decodeJdbcUrl(jdbcUrlBase64, POSTGRESQL_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = decodeJdbcUrl(jdbcUrlBase64, DB2_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
