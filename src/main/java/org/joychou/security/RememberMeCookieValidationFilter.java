package org.joychou.security;

import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.regex.Pattern;

/**
 * Spring Security's remember-me services Base64-decode the attacker-controlled
 * remember-me cookie. Bound its length and validate its alphabet before it
 * reaches the decoder; malformed cookies are rejected with 400.
 */
public class RememberMeCookieValidationFilter extends OncePerRequestFilter {

    private static final String REMEMBER_ME_COOKIE = "remember-me";
    private static final int MAX_COOKIE_LENGTH = 4096;
    // Base64 (standard and url-safe) plus URL-encoded padding.
    private static final Pattern ALLOWED = Pattern.compile("^[A-Za-z0-9+/_%=-]*$");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (!REMEMBER_ME_COOKIE.equals(cookie.getName())) {
                    continue;
                }
                String value = cookie.getValue();
                if (value != null && (value.length() > MAX_COOKIE_LENGTH || !ALLOWED.matcher(value).matches())) {
                    response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Invalid remember-me cookie");
                    return;
                }
            }
        }
        chain.doFilter(request, response);
    }
}
