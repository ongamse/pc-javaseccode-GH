package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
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
        byte[] content = file.getBytes();
        // Reject any embedded XML part that declares a DTD / entities before it reaches the XML parser.
        rejectDoctypeInXmlParts(content);
        StreamingReader.builder().open(new ByteArrayInputStream(content));
    }

    /**
     * Legitimate OOXML parts never contain a DOCTYPE. Fail closed if any zip entry has one
     * (or is not an ASCII-compatible encoding, which could hide it).
     */
    private static void rejectDoctypeInXmlParts(byte[] content) throws IOException {
        byte[] needle = "<!doctype".getBytes(StandardCharsets.US_ASCII);
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(content))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase();
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                byte[] buf = new byte[8192];
                byte[] window = new byte[0];
                int n;
                while ((n = zis.read(buf)) != -1) {
                    byte[] data = new byte[window.length + n];
                    System.arraycopy(window, 0, data, 0, window.length);
                    System.arraycopy(buf, 0, data, window.length, n);
                    for (int i = 0; i < n + window.length; i++) {
                        if (data[i] == 0) {
                            throw new IOException("Unsupported XML encoding in xlsx part");
                        }
                    }
                    if (indexOfIgnoreCase(data, needle) >= 0) {
                        throw new IOException("DOCTYPE is not allowed in xlsx parts");
                    }
                    int keep = Math.min(needle.length - 1, data.length);
                    window = new byte[keep];
                    System.arraycopy(data, data.length - keep, window, 0, keep);
                }
            }
        }
    }

    private static int indexOfIgnoreCase(byte[] data, byte[] lowerNeedle) {
        for (int i = 0; i <= data.length - lowerNeedle.length; i++) {
            int j = 0;
            while (j < lowerNeedle.length && Character.toLowerCase((char) (data[i + j] & 0xff)) == lowerNeedle[j]) {
                j++;
            }
            if (j == lowerNeedle.length) {
                return i;
            }
        }
        return -1;
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
