package com.rasp;

import com.rasp.engine.RuleConfigLoader;
import com.rasp.engine.RuleEngine;
import com.rasp.rules.ClassLoaderRule;
import com.rasp.rules.CommandInjectionRule;
import com.rasp.rules.DeserializationRule;
import com.rasp.rules.ExpressionInjectionRule;
import com.rasp.rules.ThreadMonitorRule;

import java.util.Map;

/**
 * RASP 检测入口 —— ASM 注入的代码调用这个类的方法。
 *
 * 初始化时从 rasp-rules.json 加载规则配置，
 * 之后通过 reloadRules() 支持热加载。
 */
public class RaspProtector {

    private static final RuleEngine ruleEngine = new RuleEngine();
    private static RuleConfigLoader configLoader;

    static {
        // 注册规则实例（初始值从 JSON 加载，这里只给默认值）
        ruleEngine.register("command", new CommandInjectionRule("command-injection"));
        ruleEngine.register("deserialization", new DeserializationRule("deserialization"));
        ruleEngine.register("expression", new ExpressionInjectionRule("expression-injection"));
        ruleEngine.register("class_loading", new ClassLoaderRule("class-loading"));
        ruleEngine.register("thread", new ThreadMonitorRule("thread-monitor"));
    }

    /**
     * 从 JSON 配置文件初始化规则参数。
     * AgentMain 在 premain/agentmain 中调用。
     */
    public static void initFromConfig(String configPath) {
        configLoader = new RuleConfigLoader(configPath);
        try {
            Map<String, Object> config = configLoader.load();
            for (Map.Entry<String, Object> entry : config.entrySet()) {
                String eventType = entry.getKey();
                if (entry.getValue() instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> ruleConfig = (Map<String, Object>) entry.getValue();
                    var rules = ruleEngine.getAllRules().get(eventType);
                    if (rules != null) {
                        for (var rule : rules) {
                            rule.updateFromConfig(ruleConfig);
                        }
                    }
                }
            }
            configLoader.markLoaded();
            System.out.println("[RASP] 配置加载成功: " + config.size() + " 个规则组");
            printConfig(config);
        } catch (Exception e) {
            System.err.println("[RASP] 配置加载失败，使用默认规则: " + e.getMessage());
        }
    }

    /**
     * 检查配置文件是否变化，如有变化则重新加载。
     * 由 AgentMain 的后台线程定时调用。
     */
    public static void reloadRules() {
        if (configLoader != null) {
            configLoader.reloadIfChanged(ruleEngine);
        }
    }

    // --- 命令执行检测 ---
    public static void checkCommand(String cmd) {
        try {
            ruleEngine.check("command", cmd);
        } catch (SecurityException e) {
            throw e; // 阻断异常透传
        } catch (Throwable t) {
            System.err.println("[RASP] 命令执行检测异常，降级放行: " + t.getMessage());
        }
    }

    // --- 反序列化检测 ---
    public static void checkDeserialization(String className) {
        try {
            ruleEngine.check("deserialization", className);
        } catch (SecurityException e) {
            throw e; // 阻断异常透传
        } catch (Throwable t) {
            System.err.println("[RASP] 反序列化检测异常，降级放行: " + t.getMessage());
        }
    }

    // --- 表达式注入检测 ---
    public static void checkExpression(String scriptContent) {
        try {
            ruleEngine.check("expression", scriptContent);
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            System.err.println("[RASP] 表达式检测异常，降级放行: " + t.getMessage());
        }
    }

    // --- 类加载检测 ---
    public static void checkClassLoading(String className) {
        try {
            ruleEngine.check("class_loading", className);
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            System.err.println("[RASP] 类加载检测异常，降级放行: " + t.getMessage());
        }
    }

    // --- 线程启动监控 ---
    public static void checkThreadStart(String callerName) {
        try {
            ruleEngine.check("thread", callerName);
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            System.err.println("[RASP] 线程检测异常，降级放行: " + t.getMessage());
        }
    }

    // --- 防御开关 ---
    public static boolean isDefenseEnabled() {
        return ruleEngine.isDefenseEnabled();
    }

    public static void setDefenseEnabled(boolean enabled) {
        ruleEngine.setDefenseEnabled(enabled);
    }

    public static RuleEngine getRuleEngine() {
        return ruleEngine;
    }

    @SuppressWarnings("unchecked")
    private static void printConfig(Map<String, Object> config) {
        for (Map.Entry<String, Object> e : config.entrySet()) {
            if (e.getValue() instanceof Map) {
                Map<String, Object> m = (Map<String, Object>) e.getValue();
                StringBuilder sb = new StringBuilder();
                sb.append("  ").append(e.getKey()).append(": enabled=").append(m.get("enabled"));
                if (m.containsKey("whitelist")) {
                    sb.append(", whitelist=").append(m.get("whitelist"));
                }
                if (m.containsKey("dangerous")) {
                    sb.append(", dangerous=").append(m.get("dangerous"));
                }
                if (m.containsKey("blacklist")) {
                    Object bl = m.get("blacklist");
                    sb.append(", blacklist=").append(bl instanceof java.util.List ? ((java.util.List<?>) bl).size() + " 个类名" : bl);
                }
                System.out.println(sb);
            }
        }
    }
}