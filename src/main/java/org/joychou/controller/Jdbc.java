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
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcHost(jdbcUrl, "postgresql");
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcHost(jdbcUrl, "db2");
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Only allow the expected driver and a single, non-internal host (SSRF protection).
     * Loopback, link-local, private and metadata addresses are rejected.
     */
    private static void checkJdbcHost(String jdbcUrl, String subProtocol) {
        String host = null;
        if (jdbcUrl != null && jdbcUrl.startsWith("jdbc:" + subProtocol + "://")) {
            try {
                URI uri = new URI(jdbcUrl.substring("jdbc:".length()));
                host = uri.getHost();
            } catch (Exception e) {
                host = null;
            }
        }
        if (host == null || !SecurityUtil.checkSSRFWithoutRedirect("http://" + host)) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
    }
}
