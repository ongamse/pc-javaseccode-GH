package org.joychou.controller.othervulns;

import com.monitorjbl.xlsx.StreamingReader;
import org.apache.poi.ss.usermodel.Workbook;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.multipart.MultipartFile;

import org.xml.sax.Attributes;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import java.io.FileInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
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
        // Reject any xlsx part that declares a DOCTYPE before it reaches the streaming reader.
        rejectDoctypeInXlsx(file.getInputStream());
        StreamingReader.builder().open(file.getInputStream());
    }


    /**
     * Stops parsing at the first root element, so only the prolog is inspected.
     */
    private static final class StopParsing extends SAXException {
        private static final long serialVersionUID = 1L;
    }


    /**
     * Scan every XML part of the xlsx (zip) with a parser that disallows DOCTYPE declarations
     * and external entities. DOCTYPE can only appear before the root element, so parsing stops
     * at the first start tag.
     */
    private static void rejectDoctypeInXlsx(InputStream in) throws IOException {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        try {
            spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("Cannot configure secure XML parser", e);
        }

        try (ZipInputStream zis = new ZipInputStream(in)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (entry.isDirectory() || !(name.endsWith(".xml") || name.endsWith(".rels"))) {
                    continue;
                }
                // Keep the parser from closing the underlying zip stream.
                InputStream entryStream = new FilterInputStream(zis) {
                    @Override
                    public void close() {
                        // no-op
                    }
                };
                try {
                    spf.newSAXParser().parse(entryStream, new DefaultHandler() {
                        @Override
                        public void startElement(String uri, String localName, String qName, Attributes attrs)
                                throws SAXException {
                            throw new StopParsing();
                        }
                    });
                } catch (StopParsing ignored) {
                    // prolog is clean
                } catch (SAXException | ParserConfigurationException e) {
                    throw new IOException("Rejected xlsx: unsafe or malformed XML part " + entry.getName(), e);
                }
            }
        }
    }


    public static void main(String[] args) throws Exception {
        StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
    }
}
