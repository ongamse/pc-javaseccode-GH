package org.joychou.controller;


import org.apache.velocity.VelocityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.apache.velocity.app.Velocity;

import java.io.StringWriter;

@RestController
@RequestMapping("/ssti")
public class SSTI {

    /** Constant template; request data is only ever bound as a context variable. */
    private static final String FIXED_TEMPLATE =
            "author: $author, address: $address, phone: $phone, input: $userInput";

    /**
     * Velocity rendering with a fixed server-side template. The request parameter
     * is treated as data (context variable), not as template source, so it cannot
     * be used for template injection.
     *
     * @param template user supplied text, rendered only as a value
     */
    @GetMapping("/velocity")
    public void velocity(String template) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");

        // User input is passed as data only; it is never parsed as a template.
        context.put("userInput", template);

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
    }
}
