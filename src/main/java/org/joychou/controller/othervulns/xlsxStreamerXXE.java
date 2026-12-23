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
import java.nio.charset.StandardCharsets;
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
        // Reject workbooks whose XML parts declare a DTD / entities (XXE) before parsing.
        try (InputStream scan = file.getInputStream()) {
            assertNoDoctype(scan);
        }
        StreamingReader.builder().open(file.getInputStream());
    }

    /**
     * Scan every XML part of the xlsx (zip) package and fail closed if it contains a DOCTYPE/ENTITY
     * declaration or is not ASCII/UTF-8 compatible (e.g. UTF-16, which could hide the declaration).
     */
    private static void assertNoDoctype(InputStream in) throws IOException {
        ZipInputStream zin = new ZipInputStream(in);
        byte[] buf = new byte[8192];
        ZipEntry entry;
        while ((entry = zin.getNextEntry()) != null) {
            String name = entry.getName().toLowerCase();
            if (!(name.endsWith(".xml") || name.endsWith(".rels") || name.endsWith(".vml"))) {
                continue;
            }
            StringBuilder window = new StringBuilder();
            int n;
            while ((n = zin.read(buf)) != -1) {
                for (int i = 0; i < n; i++) {
                    if (buf[i] == 0) {
                        throw new IOException("Unsupported XML encoding in " + entry.getName());
                    }
                }
                window.append(new String(buf, 0, n, StandardCharsets.ISO_8859_1));
                String upper = window.toString().toUpperCase();
                if (upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY")) {
                    throw new IOException("DOCTYPE/ENTITY declarations are not allowed in " + entry.getName());
                }
                // keep a short tail so markers split across chunks are still detected
                if (window.length() > 16) {
                    window.delete(0, window.length() - 16);
                }
            }
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
