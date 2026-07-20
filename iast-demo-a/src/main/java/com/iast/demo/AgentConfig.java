package com.iast.demo;

import java.util.HashSet;
import java.util.Set;

public class AgentConfig {
    private static final Set<String> excludedClassPrefixes = new HashSet<String>();
    private static final Set<String> disabledFeatures = new HashSet<String>();

    public static void init() {
        loadSet("iast.exclude.prefixes", excludedClassPrefixes);
        loadSet("iast.disable.features", disabledFeatures);
        System.out.println("[IAST Agent] exclude prefixes=" + excludedClassPrefixes + ", disable features=" + disabledFeatures);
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
        if (!isFeatureEnabled("propagator") && (
                "java/lang/String".equals(internalName)
                || "java/lang/StringBuilder".equals(internalName)
                || "java/lang/StringBuffer".equals(internalName)
                || "java/net/URLDecoder".equals(internalName))) {
            return false;
        }
        if (!isFeatureEnabled("thread-transfer") && (
                "java/lang/Thread".equals(internalName)
                || "java/util/concurrent/ThreadPoolExecutor".equals(internalName))) {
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
