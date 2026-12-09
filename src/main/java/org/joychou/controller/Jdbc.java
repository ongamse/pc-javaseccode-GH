package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.sql.DriverManager;
import java.util.Arrays;
import java.util.List;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * Hosts the endpoints below may connect to. Empty (default) rejects every url.
     */
    @Value("${joychou.security.jdbc.allowed.hosts:}")
    private String allowedHosts;

    private List<String> allowedHostList() {
        return Arrays.asList(allowedHosts.split("\\s*,\\s*"));
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        if (!SecurityUtil.checkJdbcUrl(jdbcUrl, "postgresql", allowedHostList())) {
            throw new IllegalArgumentException("JDBC url is not allowed");
        }
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        if (!SecurityUtil.checkJdbcUrl(jdbcUrl, "db2", allowedHostList())) {
            throw new IllegalArgumentException("JDBC url is not allowed");
        }
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
