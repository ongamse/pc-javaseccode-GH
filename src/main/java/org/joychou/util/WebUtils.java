package org.joychou.util;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import java.io.*;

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


    public static String json2Jsonp(String callback, String jsonStr) {
        return HtmlUtils.htmlEscape(callback) + "(" + escapeJsonForScript(jsonStr) + ")";
    }

    /**
     * Escape characters that can break out of a script/HTML context using JSON string
     * unicode escapes. The result is still equivalent JSON for any parser.
     */
    public static String escapeJsonForScript(String jsonStr) {
        if (jsonStr == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(jsonStr.length());
        for (int i = 0; i < jsonStr.length(); i++) {
            char c = jsonStr.charAt(i);
            switch (c) {
                case '<':
                case '>':
                case '&':
                case (char) 0x2028:
                case (char) 0x2029:
                    sb.append(String.format("\\u%04x", (int) c));
                    break;
                default:
                    sb.append(c);
            }
        }
        return sb.toString();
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
