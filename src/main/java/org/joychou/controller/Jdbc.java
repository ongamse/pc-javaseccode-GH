package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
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

    private static final Pattern JDBC_URL_PATTERN =
            Pattern.compile("^jdbc:(postgresql|db2)://([A-Za-z0-9.-]{1,253})(?::[0-9]{1,5})?/[A-Za-z0-9_]{1,64}$");

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "postgresql");
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Only allow plain <code>jdbc:&lt;vendor&gt;://host[:port]/database</code> urls (no driver properties /
     * query string) whose host does not resolve to an internal or blocked address.
     */
    private static void checkJdbcUrl(String jdbcUrl, String vendor) {
        Matcher m = JDBC_URL_PATTERN.matcher(jdbcUrl);
        if (!m.matches() || !vendor.equals(m.group(1))) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        if (SSRFChecker.isInternalIpByUrl("http://" + m.group(2) + "/")) {
            throw new IllegalArgumentException("Illegal jdbc url host");
        }
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "db2");
        DriverManager.getConnection(jdbcUrl);
    }
}
