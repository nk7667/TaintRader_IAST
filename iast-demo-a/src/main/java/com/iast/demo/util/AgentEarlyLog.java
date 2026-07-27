package com.iast.demo.util;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

public class AgentEarlyLog {

    private static final Path LOG_PATH = initPath();

    public static void write(String message) {
        if (LOG_PATH == null) return;
        try {
            String line = System.currentTimeMillis() + " " + message + System.lineSeparator();
            OpenOption[] options = new OpenOption[] {
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            };
            Files.write(LOG_PATH, line.getBytes(StandardCharsets.UTF_8), options);
        } catch (Throwable ignored) {
        }
    }

    private static Path initPath() {
        try {
            String override = System.getProperty("iast.earlylog.path", "").trim();
            Path path;
            if (!override.isEmpty()) {
                path = Paths.get(override);
            } else {
                path = Paths.get(System.getProperty("java.io.tmpdir"), "iast-agent-early.log");
            }
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            return path;
        } catch (Throwable ignored) {
            return null;
        }
    }
}
