package org.joychou.controller;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.parser.Feature;
import org.joychou.util.WebUtils;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.ResponseBody;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;


@Controller
@RequestMapping("/fastjson")
public class Fastjson {

    @RequestMapping(value = "/deserialize", method = {RequestMethod.POST})
    @ResponseBody
    public String Deserialize(@RequestBody String params) {
        // 如果Content-Type不设置application/json格式，post数据会被url编码
        try {
            // 将post提交的string转换为json
            JSONObject ob = JSON.parseObject(params);
            return WebUtils.escapeHtml(ob.get("name").toString());
        } catch (Exception e) {
            return WebUtils.escapeHtml(e.toString());
        }
    }

    /**
     * Load the demo payload from a classpath resource instead of embedding
     * the encoded bytecode inline in source.
     */
    private static String loadPayload() throws IOException {
        try (InputStream in = Fastjson.class.getResourceAsStream("/fastjson/templates_payload.json")) {
            if (in == null) {
                throw new IOException("payload resource not found");
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
        }
    }

    public static void main(String[] args) throws IOException {
        // Open calc in mac
        String payload = loadPayload();
        JSON.parseObject(payload, Feature.SupportNonPublicField);
    }
}
