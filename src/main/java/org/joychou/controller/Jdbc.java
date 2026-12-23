package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.HashSet;
import java.util.Set;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * Comma separated list of the only JDBC urls that may be requested by clients.
     * Empty by default, so every client supplied connection string is rejected (fail closed).
     */
    @Value("${joychou.jdbc.allowed-urls:}")
    private String allowedUrls;

    @ResponseStatus(HttpStatus.FORBIDDEN)
    private static class JdbcUrlNotAllowedException extends RuntimeException {
        JdbcUrlNotAllowedException() {
            super("JDBC url is not allowed");
        }
    }

    /**
     * Decode the client supplied base64 value and only accept it when it exactly matches
     * an allowlisted JDBC url. Client input never becomes an arbitrary connection string.
     */
    private String resolveAllowedJdbcUrl(String jdbcUrlBase64) {
        if (jdbcUrlBase64 == null) {
            throw new JdbcUrlNotAllowedException();
        }
        String jdbcUrl;
        try {
            jdbcUrl = new String(java.util.Base64.getDecoder().decode(jdbcUrlBase64), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new JdbcUrlNotAllowedException();
        }

        Set<String> allowed = new HashSet<>();
        if (allowedUrls != null) {
            for (String u : allowedUrls.split(",")) {
                if (!u.trim().isEmpty()) {
                    allowed.add(u.trim());
                }
            }
        }
        if (!allowed.contains(jdbcUrl)) {
            log.warn("Rejected JDBC url that is not in the allowlist");
            throw new JdbcUrlNotAllowedException();
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = resolveAllowedJdbcUrl(jdbcUrlBase64);
        try (Connection ignored = DriverManager.getConnection(jdbcUrl)) {
            log.info("Connected to allowlisted JDBC url");
        }
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = resolveAllowedJdbcUrl(jdbcUrlBase64);
        try (Connection ignored = DriverManager.getConnection(jdbcUrl)) {
            log.info("Connected to allowlisted JDBC url");
        }
    }
}
