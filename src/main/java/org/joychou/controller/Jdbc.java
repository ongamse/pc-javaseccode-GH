package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.sql.DriverManager;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    @Value("${joychou.jdbc.allowed.hosts:}")
    private String allowedHostsConfig;

    private Set<String> allowedHosts() {
        Set<String> hosts = new HashSet<String>();
        for (String h : allowedHostsConfig.split(",")) {
            String t = h.trim().toLowerCase(Locale.ROOT);
            if (!t.isEmpty()) {
                hosts.add(t);
            }
        }
        return hosts;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        if (!SecurityUtil.checkJdbcUrl(jdbcUrl, "postgresql", allowedHosts())) {
            throw new IllegalArgumentException("jdbc url not allowed");
        }
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        if (!SecurityUtil.checkJdbcUrl(jdbcUrl, "db2", allowedHosts())) {
            throw new IllegalArgumentException("jdbc url not allowed");
        }
        DriverManager.getConnection(jdbcUrl);
    }
}
