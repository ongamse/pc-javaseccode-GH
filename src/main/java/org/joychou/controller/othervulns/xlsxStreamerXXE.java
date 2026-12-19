package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;

import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

import java.io.FileInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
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
        // Reject workbooks whose XML parts carry a DOCTYPE / external entities
        // before they reach the vulnerable xlsx-streamer parser.
        try (InputStream in = file.getInputStream()) {
            assertNoDoctypeInXmlParts(in);
        }
        StreamingReader.builder().open(file.getInputStream());
    }

    private static final long MAX_UNCOMPRESSED_BYTES = 256L * 1024 * 1024;

    /**
     * Parse every XML part of the OOXML package with DOCTYPE and external entities disabled.
     * A legitimate xlsx never contains a DOCTYPE, so any such part is rejected.
     */
    private static void assertNoDoctypeInXmlParts(InputStream raw) throws IOException {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        try {
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            spf.setNamespaceAware(true);
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("Unable to configure secure XML parser", e);
        }

        long[] total = {0L};
        try (ZipInputStream zip = new ZipInputStream(raw)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase();
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                InputStream limited = new FilterInputStream(zip) {
                    @Override
                    public int read() throws IOException {
                        int b = super.read();
                        if (b >= 0 && ++total[0] > MAX_UNCOMPRESSED_BYTES) {
                            throw new IOException("xlsx too large");
                        }
                        return b;
                    }

                    @Override
                    public int read(byte[] buf, int off, int len) throws IOException {
                        int n = super.read(buf, off, len);
                        if (n > 0 && (total[0] += n) > MAX_UNCOMPRESSED_BYTES) {
                            throw new IOException("xlsx too large");
                        }
                        return n;
                    }

                    @Override
                    public void close() {
                        // keep the underlying zip stream open for the next entry
                    }
                };
                try {
                    XMLReader reader = spf.newSAXParser().getXMLReader();
                    reader.setContentHandler(new DefaultHandler());
                    reader.parse(new InputSource(limited));
                } catch (SAXException | ParserConfigurationException e) {
                    throw new IOException("Invalid or unsafe XML in xlsx part: " + entry.getName(), e);
                }
            }
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
