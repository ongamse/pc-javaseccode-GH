package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;


/**
 * Desc:  xlsx-streamer xxe vuln code
 * Usage: xl/workbook.xml
 * Ref:   https://www.itread01.com/hkpcyyp.html
 * Fix:   update xlsx-streamer to 2.1.0 or above
 *
 * @author JoyChou @2019-09-05
 */
@Controller
@RequestMapping("xlsx-streamer")
public class xlsxStreamerXXE {


    @GetMapping("/upload")
    public String index() {
        return "xxe_upload"; // return xxe_upload.html page
    }


    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        // Reject workbooks whose XML parts declare a DTD / entities before the (DTD-enabled) parser sees them.
        try (InputStream in = file.getInputStream()) {
            if (containsDoctype(in)) {
                throw new IllegalArgumentException("DOCTYPE/ENTITY declarations are not allowed in xlsx XML parts");
            }
        }
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Scan every XML part of the OOXML zip for a DOCTYPE or ENTITY declaration, in UTF-8/ASCII
     * as well as UTF-16 (LE/BE) encodings. Fails closed on any malformed archive.
     */
    private static boolean containsDoctype(InputStream raw) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(raw)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                if (streamContains(zis)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Streaming scan (bounded memory) of one entry; keeps a small carry-over so a token split
     * across two reads is still found.
     */
    private static boolean streamContains(InputStream in) throws IOException {
        List<byte[]> patterns = new ArrayList<>();
        int maxLen = 0;
        for (String token : new String[]{"<!DOCTYPE", "<!ENTITY"}) {
            for (Charset cs : new Charset[]{StandardCharsets.US_ASCII, StandardCharsets.UTF_16LE, StandardCharsets.UTF_16BE}) {
                byte[] p = token.getBytes(cs);
                patterns.add(p);
                maxLen = Math.max(maxLen, p.length);
            }
        }
        byte[] carry = new byte[0];
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            byte[] window = new byte[carry.length + n];
            System.arraycopy(carry, 0, window, 0, carry.length);
            System.arraycopy(buf, 0, window, carry.length, n);
            for (byte[] p : patterns) {
                if (indexOf(window, p) >= 0) {
                    return true;
                }
            }
            int keep = Math.min(maxLen - 1, window.length);
            carry = new byte[keep];
            System.arraycopy(window, window.length - keep, carry, 0, keep);
        }
        return false;
    }

    private static int indexOf(byte[] data, byte[] pattern) {
        outer:
        for (int i = 0; i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
