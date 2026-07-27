package com.iast.demo;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class AgentConfig {
    private static final Set<String> excludedClassPrefixes = new HashSet<String>();
    private static final Set<String> disabledFeatures = new HashSet<String>();
    // 应用包前缀（内部路径格式，点号已转斜杠），用于应用包路径自动插桩
    private static String[] appPackages = new String[0];

    public static void init() {
        loadSet("iast.exclude.prefixes", excludedClassPrefixes);
        loadSet("iast.disable.features", disabledFeatures);
        loadAppPackages();
        System.out.println("[IAST Agent] exclude prefixes=" + excludedClassPrefixes + ", disable features=" + disabledFeatures + ", app packages=" + java.util.Arrays.toString(appPackages));
    }

    /**
     * 读取 -Diast.app.packages 配置，解析为 String[] 包前缀列表（内部路径格式）。
     * 示例: -Diast.app.packages=org.owasp.benchmark.testcode,com.example.app
     * 解析后: ["org/owasp/benchmark/testcode", "com/example/app"]
     */
    private static void loadAppPackages() {
        String raw = System.getProperty("iast.app.packages", "");
        if (raw == null || raw.trim().isEmpty()) {
            appPackages = new String[0];
            return;
        }
        String[] parts = raw.split(",");
        List<String> list = new ArrayList<String>();
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                // 点号→斜杠，转成 JVM 内部路径格式
                list.add(trimmed.replace('.', '/'));
            }
        }
        appPackages = list.toArray(new String[0]);
    }

    /**
     * 返回配置的应用包前缀数组（内部路径格式，已点号→斜杠）。
     */
    public static String[] getAppPackages() {
        return appPackages;
    }

    public static boolean isExcludedClass(String className) {
        if (className == null) return true;
        if (className.startsWith("com/iast/demo")) return true;
        for (String prefix : excludedClassPrefixes) {
            if (className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isFeatureEnabled(String feature) {
        return !disabledFeatures.contains(feature);
    }

    public static boolean shouldRetransformClass(String className) {
        String internalName = className.replace('.', '/');
        if (isExcludedClass(internalName)) return false;

        // Propagator: String/StringBuilder/StringBuffer/URLDecoder/Paths
        if (!isFeatureEnabled("propagator") && (
                "java/lang/String".equals(internalName)
                || "java/lang/StringBuilder".equals(internalName)
                || "java/lang/StringBuffer".equals(internalName)
                || "java/net/URLDecoder".equals(internalName)
                || "java/nio/file/Paths".equals(internalName))) {
            return false;
        }

        // Thread transfer: Thread/ThreadPoolExecutor
        if (!isFeatureEnabled("thread-transfer") && (
                "java/lang/Thread".equals(internalName)
                || "java/util/concurrent/ThreadPoolExecutor".equals(internalName))) {
            return false;
        }

        // SQL Sink: Statement/PreparedStatement 实现类（由 SinkTransformer.isStatementClass/isPreparedStatementClass 动态检测）
        if (!isFeatureEnabled("sql-sink") && (
                internalName.contains("Statement") || internalName.contains("PreparedStatement"))) {
            return false;
        }

        // XXE Sink: SAXParser/DocumentBuilder 实现类
        if (!isFeatureEnabled("xxe-sink") && (
                internalName.startsWith("javax/xml/parsers/")
                || internalName.contains("SAXParser") || internalName.contains("DocumentBuilder"))) {
            return false;
        }

        // SpEL Sink: SpelExpressionParser
        if (!isFeatureEnabled("spel-sink") && (
                internalName.startsWith("org/springframework/expression/"))) {
            return false;
        }

        // NIO Path Sink: Files
        if (!isFeatureEnabled("nio-path-sink") && "java/nio/file/Files".equals(internalName)) {
            return false;
        }

        return true;
    }

    private static void loadSet(String key, Set<String> target) {
        String value = System.getProperty(key, "");
        if (value == null || value.trim().isEmpty()) return;
        String[] parts = value.split(",");
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                target.add(trimmed.replace('.', '/'));
            }
        }
    }
}
