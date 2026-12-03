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
     * Server-side allowlist of Velocity templates. The user only selects a
     * template by name; user input is never parsed as template source.
     */
    private static final Map<String, String> TEMPLATES;

    static {
        Map<String, String> t = new HashMap<String, String>();
        t.put("author", "Author: $author");
        t.put("address", "Address: $address");
        t.put("phone", "Phone: $phone");
        TEMPLATES = Collections.unmodifiableMap(t);
    }

    /**
     * Renders one of the predefined Velocity templates selected by name.
     *
     * @param template name of an allowlisted template (author, address, phone)
     */
    @GetMapping("/velocity")
    public ResponseEntity<String> velocity(String template) {
        String templateSource = template == null ? null : TEMPLATES.get(template);
        if (templateSource == null) {
            return ResponseEntity.badRequest().body("unknown template");
        }

        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", templateSource);
        return ResponseEntity.ok(swOut.toString());
    }
}
