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
     * Decode the base64 jdbc url and accept it only when {@link SecurityUtil#checkJdbcUrl(String)}
     * allows it (known scheme, no connection properties, non-internal host).
     */
    private static String decodeAndCheck(String jdbcUrlBase64) {
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = SecurityUtil.checkJdbcUrl(new String(b, java.nio.charset.StandardCharsets.UTF_8));
        if (jdbcUrl == null) {
            throw new IllegalArgumentException("[-] Illegal jdbc url");
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = decodeAndCheck(jdbcUrlBase64);
        log.info("jdbc connect to postgresql");
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = decodeAndCheck(jdbcUrlBase64);
        log.info("jdbc connect to db2");
        DriverManager.getConnection(jdbcUrl);
    }
}
