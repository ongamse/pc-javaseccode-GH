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
import java.util.Locale;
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
        // xlsx-streamer 2.0.0 parses the XML parts with a non-hardened parser, so reject any
        // package whose XML parts declare a DTD / entities before handing it to the library.
        rejectXmlWithDtd(file.getInputStream());
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Scan every entry of the xlsx (zip) package and reject it if an XML part contains a DOCTYPE
     * or ENTITY declaration, or is not single-byte-compatible (e.g. UTF-16/32 that could hide one).
     */
    private static void rejectXmlWithDtd(InputStream in) throws IOException {
        final int keep = 8; // length of the longest marker minus one
        byte[] buf = new byte[8192];
        try (ZipInputStream zis = new ZipInputStream(in)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (!(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                String tail = "";
                int n;
                while ((n = zis.read(buf)) != -1) {
                    for (int i = 0; i < n; i++) {
                        if (buf[i] == 0) {
                            throw new IOException("Unsupported XML encoding in xlsx part: " + name);
                        }
                    }
                    String window = tail + new String(buf, 0, n, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
                    if (window.contains("<!doctype") || window.contains("<!entity")) {
                        throw new IOException("DTD/entity declarations are not allowed in xlsx part: " + name);
                    }
                    tail = window.length() > keep ? window.substring(window.length() - keep) : window;
                }
            }
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
