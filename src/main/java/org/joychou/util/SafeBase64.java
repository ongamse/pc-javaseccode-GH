package org.joychou.util;

import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Bounded and validated Base64 decoding for untrusted input.
 * The input length is limited and the alphabet is checked before decoding.
 */
public final class SafeBase64 {

    /** Max accepted length (characters) of an untrusted Base64 string. */
    public static final int DEFAULT_MAX_LENGTH = 8192;

    private static final Pattern STANDARD_ALPHABET = Pattern.compile("^[A-Za-z0-9+/]*={0,2}$");

    private SafeBase64() {
    }

    public static byte[] decode(String input) {
        return decode(input, DEFAULT_MAX_LENGTH);
    }

    /**
     * @param input     untrusted standard-alphabet Base64 string
     * @param maxLength maximum accepted input length
     * @return decoded bytes
     * @throws IllegalArgumentException if input is null, too long or not valid Base64
     */
    public static byte[] decode(String input, int maxLength) {
        if (input == null) {
            throw new IllegalArgumentException("Base64 input is null");
        }
        if (input.length() > maxLength) {
            throw new IllegalArgumentException("Base64 input too long");
        }
        if (!STANDARD_ALPHABET.matcher(input).matches()) {
            throw new IllegalArgumentException("Illegal base64 character");
        }
        return Base64.getDecoder().decode(input);
    }
}
