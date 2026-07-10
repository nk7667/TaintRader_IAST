package com.rasp.engine;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/**
 * 从 JSON 配置文件加载规则，并支持热加载（文件修改后自动更新）。
 *
 * 热加载原理：后台线程定时检查文件的 lastModified，
 * 变了就重新 load() 并调用每个 Rule 的 updateFromConfig()。
 */
public class RuleConfigLoader {

    private final String configPath;
    private long lastModified = 0;

    public RuleConfigLoader(String configPath) {
        this.configPath = configPath;
    }

    /**
     * 加载配置，返回 Map<String, Map>，key 是事件类型。
     */
    public Map<String, Object> load() {
        String json = readFile();
        return SimpleJson.parse(json);
    }

    /**
     * 如果文件被修改过，重新加载并调用每个 Rule 的 updateFromConfig。
     */
    public void reloadIfChanged(RuleEngine engine) {
        Path path = Paths.get(configPath);
        if (!Files.exists(path)) {
            return;
        }
        try {
            long current = Files.getLastModifiedTime(path).toMillis();
            if (current == lastModified) {
                return;
            }
            lastModified = current;

            Map<String, Object> config = load();
            for (Map.Entry<String, List<Rule>> entry : engine.getAllRules().entrySet()) {
                String eventType = entry.getKey();
                Object typeConfig = config.get(eventType);
                if (typeConfig instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> ruleConfig = (Map<String, Object>) typeConfig;
                    for (Rule rule : entry.getValue()) {
                        rule.updateFromConfig(ruleConfig);
                    }
                }
            }
            System.out.println("[RASP] 配置已热加载: " + config.size() + " 个规则组");
            for (Map.Entry<String, Object> e : config.entrySet()) {
                System.out.println("  " + e.getKey() + ": " + summarize(e.getValue()));
            }
        } catch (IOException e) {
            System.err.println("[RASP] 配置热加载失败: " + e.getMessage());
        }
    }

    public void markLoaded() {
        Path path = Paths.get(configPath);
        if (Files.exists(path)) {
            try {
                lastModified = Files.getLastModifiedTime(path).toMillis();
            } catch (IOException ignored) {
            }
        }
    }

    private String readFile() {
        Path path = Paths.get(configPath);
        if (Files.exists(path)) {
            try {
                return Files.readString(path);
            } catch (IOException e) {
                throw new RuntimeException("读取配置文件失败: " + configPath, e);
            }
        }
        // fallback: 从 classpath 读取
        // 注意：Bootstrap ClassLoader 加载的类 getClassLoader() 返回 null，
        // 所以优先用 Thread 的 context ClassLoader
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        if (cl == null) {
            cl = ClassLoader.getSystemClassLoader();
        }
        try (InputStream is = cl.getResourceAsStream(configPath)) {
            if (is == null && cl != ClassLoader.getSystemClassLoader()) {
                // 再试 system classloader
                InputStream is2 = ClassLoader.getSystemClassLoader().getResourceAsStream(configPath);
                if (is2 != null) {
                    return new String(is2.readAllBytes());
                }
            }
            if (is == null) {
                throw new RuntimeException("配置文件未找到: " + configPath);
            }
            return new String(is.readAllBytes());
        } catch (IOException e) {
            throw new RuntimeException("读取配置文件失败: " + configPath, e);
        }
    }

    private String summarize(Object cfg) {
        if (cfg instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) cfg;
            StringBuilder sb = new StringBuilder();
            sb.append("enabled=").append(m.get("enabled"));
            if (m.containsKey("whitelist")) {
                sb.append(", whitelist=").append(m.get("whitelist"));
            }
            if (m.containsKey("dangerous")) {
                sb.append(", dangerous=").append(m.get("dangerous"));
            }
            if (m.containsKey("blacklist")) {
                Object bl = m.get("blacklist");
                if (bl instanceof List) {
                    sb.append(", blacklist=").append(((List<?>) bl).size()).append(" 个类名");
                }
            }
            return sb.toString();
        }
        return cfg.toString();
    }
}