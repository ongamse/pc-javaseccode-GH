package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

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
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl));
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl));
    }

    /**
     * Only allow postgresql/db2 jdbc urls whose host is in the SSRF safe-domain whitelist and which
     * carry no driver properties (query string / ';' properties), since those can select
     * arbitrary classes or files. Fails closed.
     */
    private static String checkJdbcUrl(String jdbcUrl) {
        String prefix = null;
        for (String p : new String[]{"jdbc:postgresql://", "jdbc:db2://"}) {
            if (jdbcUrl.startsWith(p)) {
                prefix = p;
                break;
            }
        }
        if (prefix == null || jdbcUrl.indexOf('?') != -1 || jdbcUrl.indexOf(';') != -1
                || jdbcUrl.indexOf('\\') != -1 || jdbcUrl.indexOf('@') != -1) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        // reuse the whitelist check on the host part
        if (!SecurityUtil.checkSSRFByWhitehosts("http://" + jdbcUrl.substring(prefix.length()))) {
            throw new IllegalArgumentException("Illegal jdbc url host");
        }
        return jdbcUrl;
    }
}
