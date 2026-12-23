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

    private static final String[] ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico"};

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

        if (imgFile == null || imgFile.isEmpty() || imgFile.indexOf('\0') >= 0) {
            return "File doesn't exist or is not a file.";
        }

        // Only image files located inside the base directory may be read.
        String lowerName = imgFile.toLowerCase();
        boolean allowedExt = false;
        for (String ext : ALLOWED_EXTENSIONS) {
            if (lowerName.endsWith(ext)) {
                allowedExt = true;
                break;
            }
        }
        if (!allowedExt) {
            return "Bad boy. Illegal file path.";
        }

        Path baseDir = Paths.get(System.getProperty("user.dir")).toRealPath();
        Path target;
        try {
            // resolve + toRealPath canonicalizes (.., symlinks) before the containment check
            target = baseDir.resolve(imgFile).normalize().toRealPath();
        } catch (IOException | InvalidPathException e) {
            return "File doesn't exist or is not a file.";
        }
        if (!target.startsWith(baseDir)) {
            logger.info("Illegal file path: " + imgFile);
            return "Bad boy. Illegal file path.";
        }

        if (Files.isRegularFile(target)) {
            byte[] data = Files.readAllBytes(target);
            return new String(Base64.encodeBase64(data));
        } else {
            return "File doesn't exist or is not a file.";
        }
    }

    public static void main(String[] argv) throws IOException {
        String aa = new String(Files.readAllBytes(Paths.get("pom.xml")), StandardCharsets.UTF_8);
        System.out.println(aa);
    }
}