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

    // Constant template source; request data must never be concatenated into it.
    private static final String FIXED_TEMPLATE = "$author $address $phone $userInput";

    /**
     * SSTI of Java velocity. The latest Velocity version still has this problem.
     * The user-supplied value is passed as a context variable of a fixed template,
     * so it is never evaluated as Velocity template code.
     *
     * @param template user input (treated as data)
     */
    @GetMapping("/velocity")
    public void velocity(String template) {
        Velocity.init();

        VelocityContext context = new VelocityContext();

        context.put("author", "Elliot A.");
        context.put("address", "217 E Broadway");
        context.put("phone", "555-1337");

        // The user input is only bound as a context variable (data), never parsed as template source.
        context.put("userInput", template);

        StringWriter swOut = new StringWriter();
        Velocity.evaluate(context, swOut, "test", FIXED_TEMPLATE);
    }
}
