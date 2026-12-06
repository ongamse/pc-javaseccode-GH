package org.joychou.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.util.HtmlUtils;
import org.apache.commons.lang.StringUtils;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;

/**
 * Java get real ip. More details: https://joychou.org/web/how-to-get-real-ip.html
 *
 * @author JoyChou @ 2017-12-29
 */
@RestController
@RequestMapping("/ip")
public class IPForge {

    /**
     * Comma separated IPs of reverse proxies allowed to set X-Real-IP. Empty (default) trusts no proxy.
     */
    private final List<String> trustedProxies;

    public IPForge(@Value("${joychou.security.trusted.proxies:}") String[] trustedProxies) {
        List<String> proxies = new ArrayList<>();
        for (String p : trustedProxies) {
            if (StringUtils.isNotBlank(p)) {
                proxies.add(p.trim());
            }
        }
        this.trustedProxies = proxies;
    }

    // no any proxy
    @RequestMapping("/noproxy")
    public static String noProxy(HttpServletRequest request) {
        return request.getRemoteAddr();
    }


    /**
     * proxy_set_header X-Real-IP $remote_addr;
     * proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for
     * if code used X-Forwarded-For to get ip, the code must be vulnerable.
     */
    @RequestMapping("/proxy")
    @ResponseBody
    public String proxy(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        String ip = null;
        // Only trust X-Real-IP when the direct peer is a configured trusted proxy.
        if (StringUtils.isNotBlank(remoteAddr) && trustedProxies.contains(remoteAddr)) {
            ip = request.getHeader("X-Real-IP");
        }
        if (StringUtils.isNotBlank(ip)) {
            return HtmlUtils.htmlEscape(ip);
        }
        if (StringUtils.isNotBlank(remoteAddr)) {
            return HtmlUtils.htmlEscape(remoteAddr);
        }
        return "";
    }


}
