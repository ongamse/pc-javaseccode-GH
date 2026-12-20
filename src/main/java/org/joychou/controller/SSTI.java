package org.joychou.controller;


import org.apache.velocity.VelocityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.apache.velocity.app.Velocity;

import org.springframework.http.ResponseEntity;

import java.io.StringWriter;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/ssti")
public class SSTI {

    /**
     * Server-side templates that a caller may select by name. The caller never
     * supplies template text, so attacker-controlled input is never evaluated
     * as a Velocity template.
     */
    private static final Map<String, String> TEMPLATES;

    static {
        Map<String, String> templates = new HashMap<String, String>();
        templates.put("author", "Author: $author");
        templates.put("address", "Address: $address");
        templates.put("phone", "Phone: $phone");
        TEMPLATES = Collections.unmodifiableMap(templates);
    }

    /**
     * Render a predefined Velocity template selected by name (allowlist).
     *
     * @param template name of a predefined template: author, address or phone
     */
    @GetMapping("/velocity")
    public ResponseEntity<String> velocity(String template) {
        String templateText = template == null ? null : TEMPLATES.get(template);
        if (templateText == null) {
            return ResponseEntity.badRequest().body("Unknown template");
        }

        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", templateText);
        return ResponseEntity.ok(swOut.toString());
    }
}
