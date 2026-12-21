package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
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
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    private static final Pattern POSTGRESQL_URL =
            Pattern.compile("^jdbc:postgresql://([A-Za-z0-9.-]{1,253})(?::\\d{1,5})?/[A-Za-z0-9_]{1,63}$");
    private static final Pattern DB2_URL =
            Pattern.compile("^jdbc:db2://([A-Za-z0-9.-]{1,253}):\\d{1,5}/[A-Za-z0-9_]{1,63}$");

    /**
     * Only accept plain jdbc:&lt;driver&gt;://host[:port]/database urls: no connection properties
     * (socketFactory, sslfactory, loggerFile, ... are driver-side gadgets) and no internal hosts.
     *
     * @return the validated jdbc url
     * @throws IllegalArgumentException if the url is not allowed
     */
    private static String validateJdbcUrl(String jdbcUrl, Pattern pattern) {
        Matcher m = pattern.matcher(jdbcUrl);
        if (!m.matches() || !SecurityUtil.checkSSRFWithoutRedirect("http://" + m.group(1) + "/")) {
            throw new IllegalArgumentException("[-] Illegal jdbc url");
        }
        return jdbcUrl;
    }

    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = validateJdbcUrl(new String(b, StandardCharsets.UTF_8), POSTGRESQL_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = validateJdbcUrl(new String(b, StandardCharsets.UTF_8), DB2_URL);
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
