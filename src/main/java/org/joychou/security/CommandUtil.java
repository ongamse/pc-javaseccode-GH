package org.joychou.security;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Helpers to run OS commands without a shell. Untrusted input is only accepted
 * if the executable is on a fixed allowlist and every argument is made of safe characters.
 */
public class CommandUtil {

    private static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("whoami", "id", "pwd", "date", "uname", "hostname", "ls", "echo")));

    private static final Pattern SAFE_ARG = Pattern.compile("^[a-zA-Z0-9_/.=-]+$");

    private static final Pattern SAFE_HOST = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?$");

    private CommandUtil() {
    }

    /**
     * Split a user supplied command line into an argv array (no shell involved).
     *
     * @param cmd command line, e.g. "ls -la /tmp"
     * @return argv array, or null if the executable is not allowlisted or an argument is unsafe
     */
    public static String[] toSafeArgv(String cmd) {
        if (cmd == null) {
            return null;
        }
        String trimmed = cmd.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String[] argv = trimmed.split("\\s+");
        if (!ALLOWED_COMMANDS.contains(argv[0])) {
            return null;
        }
        for (int i = 1; i < argv.length; i++) {
            if (!SAFE_ARG.matcher(argv[i]).matches()) {
                return null;
            }
        }
        return argv;
    }

    /**
     * @param host host[:port]
     * @return the host if it only contains hostname characters and an optional port, otherwise null
     */
    public static String hostFilter(String host) {
        if (host == null || !SAFE_HOST.matcher(host).matches()) {
            return null;
        }
        return host;
    }
}
