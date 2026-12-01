package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.joychou.util.SafeBase64;

import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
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
    private static final int MAX_JDBC_URL_BASE64_LENGTH = 2048;

    // Driver properties that load arbitrary classes / JNDI resources from the URL.
    private static final String[] FORBIDDEN_URL_PARAMS = {
            "socketfactory", "sslfactory", "sslhostnameverifier", "sslpasswordcallback",
            "authenticationpluginclassname", "loggerfile", "clientreroteserverlistjndiname",
            "clientrerouteserverlistjndiname"
    };

    // jdbc:<driver>://<single host>[:port][/...]  -- no userinfo, no multi-host lists, no backslashes.
    private static final Pattern JDBC_AUTHORITY = Pattern.compile("^//([a-z0-9]([a-z0-9.\\-]*[a-z0-9])?)(:[0-9]{1,5})?(?:[/?;:].*)?$");

    // Only these database hosts may be contacted; configured in application.properties.
    @Value("${joychou.security.jdbc.allowed.hosts:localhost,127.0.0.1}")
    private String allowedHostsConfig;

    private Set<String> allowedHosts() {
        Set<String> hosts = new HashSet<>();
        for (String h : Arrays.asList(allowedHostsConfig.split(","))) {
            String t = h.trim().toLowerCase(Locale.ROOT);
            if (!t.isEmpty()) {
                hosts.add(t);
            }
        }
        return hosts;
    }

    /**
     * Decode a bounded Base64 JDBC URL and make sure it targets the expected driver, an allowlisted
     * database host, and does not carry class-loading / JNDI driver properties.
     */
    private String decodeJdbcUrl(String jdbcUrlBase64, String requiredPrefix) {
        String jdbcUrl = new String(SafeBase64.decode(jdbcUrlBase64, MAX_JDBC_URL_BASE64_LENGTH),
                StandardCharsets.UTF_8);
        String lower = jdbcUrl.toLowerCase(Locale.ROOT);
        if (!lower.startsWith(requiredPrefix)) {
            throw new IllegalArgumentException("Unexpected JDBC URL scheme");
        }
        Matcher m = JDBC_AUTHORITY.matcher(lower.substring(requiredPrefix.length()));
        if (!m.matches() || !allowedHosts().contains(m.group(1))) {
            throw new IllegalArgumentException("JDBC host is not allowed");
        }
        for (String param : FORBIDDEN_URL_PARAMS) {
            if (lower.contains(param)) {
                throw new IllegalArgumentException("Forbidden JDBC URL parameter");
            }
        }
        return jdbcUrl;
    }

    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        String jdbcUrl = decodeJdbcUrl(jdbcUrlBase64, "jdbc:postgresql:");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        String jdbcUrl = decodeJdbcUrl(jdbcUrlBase64, "jdbc:db2:");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
