package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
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

    /**
     * Only plain "jdbc:&lt;db&gt;://host[:port]/database" URLs are accepted. Any connection
     * properties (query string, ';' or ':' suffixes such as socketFactory, sslfactory,
     * loggerFile, ...) are rejected because they can load attacker-chosen classes.
     */
    private static final Pattern JDBC_URL_PATTERN =
            Pattern.compile("^jdbc:(postgresql|db2)://([A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?/([A-Za-z0-9_]{1,64})$");

    private static final Set<String> ALLOWED_HOSTS = new HashSet<>(Arrays.asList("localhost", "127.0.0.1"));

    /**
     * Decode the Base64 value and validate it against the JDBC URL allowlist.
     *
     * @param jdbcUrlBase64 untrusted Base64 encoded JDBC url
     * @param expectedDb    required database sub-protocol (postgresql or db2)
     * @return the validated JDBC url
     */
    private static String decodeAndValidate(String jdbcUrlBase64, String expectedDb) {
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        Matcher m = JDBC_URL_PATTERN.matcher(jdbcUrl);
        if (!m.matches() || !expectedDb.equals(m.group(1)) || !ALLOWED_HOSTS.contains(m.group(2).toLowerCase())) {
            throw new IllegalArgumentException("Invalid jdbc url");
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = decodeAndValidate(jdbcUrlBase64, "postgresql");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = decodeAndValidate(jdbcUrlBase64, "db2");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
