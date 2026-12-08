package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.regex.Pattern;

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
    private static final int MAX_JDBC_URL_BASE64_LENGTH = 512;

    // Only host[:port]/database is accepted. No "?" / ";" / "&" properties, which is how
    // attacker-controlled driver properties (socketFactory, JNDI names, ...) reach class loading.
    private static final Pattern POSTGRESQL_URL =
            Pattern.compile("^jdbc:postgresql://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/[A-Za-z0-9_]{1,63}$");
    private static final Pattern DB2_URL =
            Pattern.compile("^jdbc:db2://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/[A-Za-z0-9_]{1,63}$");

    /**
     * Bound the input, decode it strictly and allowlist the resulting JDBC URL before use.
     */
    private static String decodeAndValidate(String jdbcUrlBase64, Pattern allowed) {
        if (jdbcUrlBase64 == null || jdbcUrlBase64.length() > MAX_JDBC_URL_BASE64_LENGTH) {
            throw new IllegalArgumentException("Invalid jdbcUrlBase64");
        }
        byte[] b = Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        if (!allowed.matcher(jdbcUrl).matches()) {
            throw new IllegalArgumentException("Invalid jdbc url");
        }
        return jdbcUrl;
    }

    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = decodeAndValidate(jdbcUrlBase64, POSTGRESQL_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = decodeAndValidate(jdbcUrlBase64, DB2_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
