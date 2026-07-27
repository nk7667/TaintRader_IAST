package com.iast.demo.util;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

public class DebugProbe {

    private static volatile String sessionId;

    public static void report(String hypothesisId, String location, String msg, String data) {
        try {
            ensureConfig();
            if (sessionId == null) return;
            String payload = "{"
                    + "\"sessionId\":\"" + escape(sessionId) + "\"," 
                    + "\"runId\":\"pre\"," 
                    + "\"hypothesisId\":\"" + escape(hypothesisId) + "\"," 
                    + "\"location\":\"" + escape(location) + "\"," 
                    + "\"msg\":\"" + escape(msg) + "\"," 
                    + "\"data\":{\"value\":\"" + escape(data) + "\"},"
                    + "\"ts\":" + System.currentTimeMillis()
                    + "}" + System.lineSeparator();
            OpenOption[] options = new OpenOption[] {
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            };
            Files.write(Paths.get(".dbg", "trae-debug-log-" + sessionId + ".ndjson"),
                    payload.getBytes(StandardCharsets.UTF_8), options);
        } catch (Throwable ignored) {
        }
    }

    private static void ensureConfig() {
        if (sessionId != null) return;
        try {
            String env = new String(Files.readAllBytes(Paths.get(".dbg", "jdbctemplate-timeout.env")), StandardCharsets.UTF_8);
            for (String line : env.split("\\r?\\n")) {
                if (line.startsWith("DEBUG_SESSION_ID=")) {
                    sessionId = line.substring("DEBUG_SESSION_ID=".length()).trim();
                    break;
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("\t", "\\t");
    }
}
