package org.joychou.util;

import java.util.regex.Pattern;

/**
 * Bounded and strictly validated Base64 decoding for untrusted input.
 */
public final class SafeBase64 {

    private static final Pattern STANDARD_BASE64 = Pattern.compile("^[A-Za-z0-9+/]*={0,2}$");

    private SafeBase64() {
    }

    /**
     * Decode standard Base64 after checking that the encoded value is non-empty, no longer than
     * maxEncodedLength characters and only contains the standard Base64 alphabet.
     *
     * @param encoded          untrusted Base64 text
     * @param maxEncodedLength maximum allowed length of the encoded text
     * @return decoded bytes
     * @throws IllegalArgumentException if the input is null, empty, too long or not valid Base64
     */
    public static byte[] decode(String encoded, int maxEncodedLength) {
        if (encoded == null || encoded.isEmpty()) {
            throw new IllegalArgumentException("Base64 input is empty");
        }
        if (encoded.length() > maxEncodedLength) {
            throw new IllegalArgumentException("Base64 input exceeds the maximum allowed length");
        }
        if (!STANDARD_BASE64.matcher(encoded).matches()) {
            throw new IllegalArgumentException("Base64 input contains illegal characters");
        }
        return java.util.Base64.getDecoder().decode(encoded);
    }
}
