package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.sql.DriverManager;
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
     * Only plain jdbc:postgresql / jdbc:db2 urls of the form jdbc:&lt;db&gt;://host[:port]/database are accepted.
     * No query string or ';' properties are allowed, so attacker-controlled driver properties
     * (socketFactory, loggerFile, ...) cannot be injected.
     */
    private static final Pattern JDBC_URL_PATTERN = Pattern.compile(
            "^jdbc:(postgresql|db2)://([A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?/[A-Za-z0-9_-]{1,63}$");

    /**
     * Allow the jdbc url only if it matches {@link #JDBC_URL_PATTERN} for the expected db type
     * and its host resolves to a public address.
     */
    private static String checkJdbcUrl(String jdbcUrl, String dbType) {
        Matcher m = JDBC_URL_PATTERN.matcher(jdbcUrl);
        if (!m.matches() || !m.group(1).equals(dbType)) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String port = m.group(3) == null ? "" : m.group(3);
        if (!SecurityUtil.isSafeUrl("http://" + m.group(2) + port + "/")) {
            throw new IllegalArgumentException("Illegal jdbc host");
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
        checkJdbcUrl(jdbcUrl, "postgresql");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        checkJdbcUrl(jdbcUrl, "db2");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
