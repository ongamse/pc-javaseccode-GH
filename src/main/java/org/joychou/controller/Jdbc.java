package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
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
     * The JDBC server host must not resolve to an internal address (SSRF).
     *
     * @param jdbcUrl the jdbc url, e.g. jdbc:postgresql://host:5432/db
     * @param driver  the only allowed jdbc sub protocol, e.g. postgresql
     * @return true if the url is allowed
     */
    private static boolean isSafeJdbcUrl(String jdbcUrl, String driver) {
        try {
            if (!jdbcUrl.startsWith("jdbc:")) {
                return false;
            }
            URI uri = new URI(jdbcUrl.substring("jdbc:".length()));
            if (!driver.equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
                return false;
            }
            return SecurityUtil.checkSSRFWithoutRedirect("http://" + uri.getHost() + "/");
        } catch (Exception e) {
            return false;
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
        if (!isSafeJdbcUrl(jdbcUrl, "postgresql")) {
            throw new IllegalArgumentException("SSRF check failed");
        }
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        if (!isSafeJdbcUrl(jdbcUrl, "db2")) {
            throw new IllegalArgumentException("SSRF check failed");
        }
        DriverManager.getConnection(jdbcUrl);
    }
}
