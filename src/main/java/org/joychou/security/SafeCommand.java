package org.joychou.security;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Allowlist for commands that are run on behalf of a remote caller.
 * Only complete command lines listed here are accepted, so no caller data
 * ever reaches the argv of the spawned process.
 */
public class SafeCommand {

    private static final Set<String> ALLOWED = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "whoami",
            "id",
            "hostname",
            "pwd",
            "uptime",
            "date",
            "uname",
            "uname -a"
    )));

    private SafeCommand() {
    }

    /**
     * Resolve a requested command line to an argv array.
     *
     * @param cmd requested command line
     * @return argv for an allowlisted command (to be run without a shell), or null if not allowed
     */
    public static String[] resolve(String cmd) {
        if (cmd == null) {
            return null;
        }
        String normalized = cmd.trim();
        if (!ALLOWED.contains(normalized)) {
            return null;
        }
        return normalized.split(" ");
    }
}
