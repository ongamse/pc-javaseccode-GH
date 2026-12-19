package org.joychou.controller;

import org.apache.commons.codec.binary.Base64;
import org.joychou.security.SecurityUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;

@RestController
public class PathTraversal {

    protected final Logger logger = LoggerFactory.getLogger(this.getClass());

    /**
     * http://localhost:8080/path_traversal/vul?filepath=../../../../../etc/passwd
     */
    @GetMapping("/path_traversal/vul")
    public String getImage(String filepath) throws IOException {
        return getImgBase64(filepath);
    }

    @GetMapping("/path_traversal/sec")
    public String getImageSec(String filepath) throws IOException {
        if (SecurityUtil.pathFilter(filepath) == null) {
            logger.info("Illegal file path: " + filepath);
            return "Bad boy. Illegal file path.";
        }
        return getImgBase64(filepath);
    }

    private String getImgBase64(String imgFile) throws IOException {

        logger.info("Working directory: " + System.getProperty("user.dir"));
        logger.info("File path: " + imgFile);

        Path target = resolveInWorkingDir(imgFile);
        if (target == null) {
            return "Bad boy. Illegal file path.";
        }

        if (Files.isRegularFile(target)) {
            // Re-check after symlink resolution so a link cannot escape the base directory.
            Path realBase = Paths.get(System.getProperty("user.dir")).toRealPath();
            if (!target.toRealPath().startsWith(realBase)) {
                return "Bad boy. Illegal file path.";
            }
            byte[] data = Files.readAllBytes(target);
            return new String(Base64.encodeBase64(data));
        } else {
            return "File doesn't exist or is not a file.";
        }
    }

    /**
     * Resolve a user supplied path against the working directory.
     *
     * @param imgFile user supplied path
     * @return normalized absolute path inside the working directory; null if it escapes it
     */
    private static Path resolveInWorkingDir(String imgFile) {
        if (imgFile == null) {
            return null;
        }
        try {
            Path base = Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
            // An absolute imgFile replaces base in resolve() and is then rejected by startsWith().
            Path target = base.resolve(imgFile).normalize();
            return target.startsWith(base) ? target : null;
        } catch (InvalidPathException e) {
            return null;
        }
    }

    public static void main(String[] argv) throws IOException {
        String aa = new String(Files.readAllBytes(Paths.get("pom.xml")), StandardCharsets.UTF_8);
        System.out.println(aa);
    }
}