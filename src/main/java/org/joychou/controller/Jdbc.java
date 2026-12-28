package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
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

    /**
     * Comma separated list of database hosts that may be connected to.
     * Empty by default, which rejects every request (fail closed).
     */
    @Value("${joychou.jdbc.allowed-hosts:}")
    private String allowedHosts;

    /**
     * Only accept <code>jdbc:&lt;subprotocol&gt;://host[:port]/db</code> urls for the given subprotocol,
     * whose host is in the allowlist and which carry no driver properties
     * (query string / ';' properties), since those can load arbitrary classes.
     */
    private void checkJdbcUrl(String jdbcUrl, String subProtocol) {
        String prefix = "jdbc:" + subProtocol + "://";
        if (jdbcUrl == null || !jdbcUrl.toLowerCase(Locale.ROOT).startsWith(prefix)
                || jdbcUrl.indexOf('?') >= 0 || jdbcUrl.indexOf(';') >= 0) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String host;
        try {
            URI uri = new URI(subProtocol + "://" + jdbcUrl.substring(prefix.length()));
            if (uri.getRawUserInfo() != null) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
            host = uri.getHost();
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        Set<String> allowed = new HashSet<String>();
        if (allowedHosts != null) {
            for (String h : allowedHosts.split(",")) {
                if (!h.trim().isEmpty()) {
                    allowed.add(h.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        if (host == null || !allowed.contains(host.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Illegal jdbc host");
        }
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        checkJdbcUrl(jdbcUrl, "postgresql");
        log.info("Connecting to an allowlisted postgresql host");
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        checkJdbcUrl(jdbcUrl, "db2");
        log.info("Connecting to an allowlisted db2 host");
        DriverManager.getConnection(jdbcUrl);
    }
}
