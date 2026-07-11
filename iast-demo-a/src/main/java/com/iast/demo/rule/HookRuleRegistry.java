package com.iast.demo.rule;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Hook 规则注册表 —— 从 JSON 配置文件加载所有插桩点定义
 *
 * 规则来源：src/main/resources/hook-rules.json
 * 不再在代码里硬编码规则，新增 Hook 点只需修改 JSON 文件。
 *
 * className 为 "*" 表示动态检测（根据字节码模式匹配）
 * HTTP 规则的 descriptor 字段存储包含匹配模式（而非精确 JVM 描述符）
 */
public class HookRuleRegistry {

    private static List<HookRule> RULES = Collections.emptyList();
    private static List<String> RETRANSFORM_CLASSES = Collections.emptyList();
    private static boolean initialized = false;

    /** 从 JSON 初始化规则（只在 Agent 启动时调用一次） */
    public static synchronized void init() {
        if (initialized) return;
        RULES = HookRuleLoader.loadRules();
        RETRANSFORM_CLASSES = HookRuleLoader.loadRetransformClasses();
        initialized = true;
    }

    // ========================= 查询方法 =========================

    /** 获取全部规则 */
    public static List<HookRule> getRules() {
        return RULES;
    }

    /** 按类型筛选规则 */
    public static List<HookRule> getRulesByType(String type) {
        List<HookRule> result = new ArrayList<HookRule>();
        for (HookRule rule : RULES) {
            if (rule.getType().equals(type)) {
                result.add(rule);
            }
        }
        return result;
    }

    /** 获取需要 retransform 的类名列表（Java 全限定名格式） */
    public static List<String> getRetransformClasses() {
        return RETRANSFORM_CLASSES;
    }

    /** 查找匹配的 Source 规则（className="*"，只按方法名+描述符匹配） */
    public static HookRule findSourceRule(String methodName, String descriptor) {
        for (HookRule rule : RULES) {
            if ("SOURCE".equals(rule.getType())
                    && rule.getMethodName().equals(methodName)
                    && rule.getDescriptor().equals(descriptor)) {
                return rule;
            }
        }
        return null;
    }

    /** 查找匹配的 Propagator 规则（className+methodName+descriptor 三重匹配） */
    public static HookRule findPropagatorRule(String className, String methodName, String descriptor) {
        for (HookRule rule : RULES) {
            if ("PROPAGATOR".equals(rule.getType())
                    && rule.getClassName().equals(className)
                    && rule.getMethodName().equals(methodName)
                    && rule.getDescriptor().equals(descriptor)) {
                return rule;
            }
        }
        return null;
    }

    /** 查找匹配的 Sink 规则（className+methodName+descriptor 三重匹配） */
    public static HookRule findSinkRule(String className, String methodName, String descriptor) {
        for (HookRule rule : RULES) {
            if ("SINK".equals(rule.getType())
                    && rule.getClassName().equals(className)
                    && rule.getMethodName().equals(methodName)
                    && rule.getDescriptor().equals(descriptor)) {
                return rule;
            }
        }
        return null;
    }
}
