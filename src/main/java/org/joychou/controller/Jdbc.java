package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.Arrays;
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
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    private static final Set<String> POSTGRESQL_PARAMS = new HashSet<String>(Arrays.asList(
            "user", "password", "ssl", "sslmode", "connecttimeout", "logintimeout",
            "sockettimeout", "applicationname", "currentschema"));
    private static final Set<String> DB2_PARAMS = new HashSet<String>(Arrays.asList(
            "user", "password", "sslconnection", "connecttimeout", "logintimeout"));

    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        checkJdbcUrl(jdbcUrl, "postgresql", POSTGRESQL_PARAMS);
        log.info("postgresql connection requested");
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        checkJdbcUrl(jdbcUrl, "db2", DB2_PARAMS);
        log.info("db2 connection requested");
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Validate an untrusted JDBC url (fail closed): only the expected sub-protocol, a single host that
     * resolves exclusively to external addresses, and allowlisted connection properties. Properties such
     * as socketFactory / sslfactory (class instantiation, CVE-2022-21724) are therefore rejected.
     */
    private static void checkJdbcUrl(String jdbcUrl, String subProtocol, Set<String> allowedParams) {
        String prefix = "jdbc:" + subProtocol + "://";
        if (!jdbcUrl.regionMatches(true, 0, prefix, 0, prefix.length())) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        String rest = jdbcUrl.substring(prefix.length());
        URI uri;
        try {
            uri = new URI(subProtocol + "://" + rest);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        if (!SSRFChecker.isSafeHost(uri.getHost())) {
            throw new IllegalArgumentException("Illegal jdbc url host");
        }

        String[] params;
        if ("postgresql".equals(subProtocol)) {
            String query = uri.getRawQuery();
            params = query == null ? new String[0] : query.split("&");
        } else {
            // db2: jdbc:db2://host:port/database:prop1=value1;prop2=value2;
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            int idx = path.indexOf(':');
            params = idx < 0 ? new String[0] : path.substring(idx + 1).split(";");
        }
        for (String param : params) {
            if (param.isEmpty()) {
                continue;
            }
            String key = param.split("=", 2)[0].toLowerCase(Locale.ROOT);
            if (!allowedParams.contains(key)) {
                throw new IllegalArgumentException("Illegal jdbc url property");
            }
        }
    }
}
