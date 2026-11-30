package org.joychou.util;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import java.io.*;
import java.util.regex.Pattern;

import com.google.common.base.Preconditions;
import org.springframework.web.util.HtmlUtils;

public class WebUtils {

    // Get request body.
    public static String getRequestBody(HttpServletRequest request) throws IOException {
        InputStream in = request.getInputStream();
        return convertStreamToString(in);
    }

    // https://stackoverflow.com/questions/309424/how-do-i-read-convert-an-inputstream-into-a-string-in-java
    public static String convertStreamToString(java.io.InputStream is) {
        java.util.Scanner s = new java.util.Scanner(is).useDelimiter("\\A");
        return s.hasNext() ? s.next() : "";
    }

    public static String getCookieValueByName(HttpServletRequest request, String cookieName) {
        Cookie cookie = org.springframework.web.util.WebUtils.getCookie(request, cookieName);
        return cookie == null ? null : cookie.getValue();
    }


    // JSONP callback: a JavaScript identifier / dotted member path only.
    private static final Pattern JSONP_CALLBACK = Pattern.compile("^[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*$");

    /**
     * HTML-encode untrusted text before it is written into a response body that browsers
     * may render as HTML. Null stays null.
     */
    public static String escapeHtml(String input) {
        return HtmlUtils.htmlEscape(input);
    }

    // CR, LF and other control characters (tab excluded) that must never reach an HTTP header.
    private static final Pattern HEADER_UNSAFE_CHARS = Pattern.compile("[\\p{Cntrl}&&[^\\t]]");

    /**
     * Neutralise header injection (CRLF / response splitting): remove CR, LF and other
     * control characters from untrusted text before it is used as an HTTP header value.
     * Null stays null.
     */
    public static String sanitizeHeaderValue(String value) {
        if (value == null) {
            return null;
        }
        return HEADER_UNSAFE_CHARS.matcher(value).replaceAll("");
    }

    /**
     * @return true if callback is a plain JavaScript identifier / dotted path.
     */
    public static boolean isValidJsonpCallback(String callback) {
        return callback != null && JSONP_CALLBACK.matcher(callback).matches();
    }

    public static String json2Jsonp(String callback, String jsonStr) {
        if (!isValidJsonpCallback(callback)) {
            return "error";
        }
        return HtmlUtils.htmlEscape(callback) + "(" + jsonStr + ")";
    }


    public static String getFileExtension(String fullName) {
        Preconditions.checkNotNull(fullName);
        String fileName = (new File(fullName)).getName();
        int dotIndex = fileName.lastIndexOf('.');
        return dotIndex == -1 ? "" : fileName.substring(dotIndex + 1);
    }


    public static String getNameWithoutExtension(String file) {
        Preconditions.checkNotNull(file);
        String fileName = (new File(file)).getName();
        int dotIndex = fileName.lastIndexOf('.');
        return dotIndex == -1 ? fileName : fileName.substring(0, dotIndex);
    }


}
