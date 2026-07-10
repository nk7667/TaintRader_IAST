package com.iast.demo.rule;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Hook 规则注册表 —— 集中管理所有插桩点定义
 *
 * 新增 Hook 规则时只需在本类编辑 RULES 列表和 RETRANSFORM_CLASSES 列表，
 * 无需修改多个 Transformer 文件。
 *
 * className 为 "*" 表示动态检测（不硬编码类名，根据字节码模式匹配）
 * HTTP 规则的 descriptor 字段存储的是描述符包含匹配模式（而非精确 JVM 描述符）
 */
public class HookRuleRegistry {

    // ========================= Handler 类常量 =========================
    private static final String HTTP_HANDLER       = "com/iast/demo/handler/HttpHandler";
    private static final String SOURCE_HANDLER     = "com/iast/demo/handler/SourceHandler";
    private static final String PROPAGATOR_HANDLER = "com/iast/demo/handler/PropagatorHandler";
    private static final String SINK_HANDLER       = "com/iast/demo/handler/SinkHandler";

    // ========================= 全部 Hook 规则 =========================
    private static final List<HookRule> RULES = Collections.unmodifiableList(Arrays.asList(

        // ========== HTTP 规则 ==========
        // 匹配方式：不硬编码类名，检测方法描述符含 javax/servlet/http/HttpServletRequest
        // className="*" 表示动态检测；descriptor 存储包含匹配模式
        new HookRule("HTTP", "*", "service",
                "javax/servlet/http/HttpServletRequest",
                HTTP_HANDLER, "onServiceEnter",
                "(Ljava/lang/Object;Ljava/lang/Object;)V",
                "ENTER", false),
        new HookRule("HTTP", "*", "service",
                "javax/servlet/http/HttpServletRequest",
                HTTP_HANDLER, "onServiceExit",
                "()V",
                "EXIT", false),
        new HookRule("HTTP", "*", "doFilter",
                "javax/servlet/http/HttpServletRequest",
                HTTP_HANDLER, "onServiceEnter",
                "(Ljava/lang/Object;Ljava/lang/Object;)V",
                "ENTER", false),
        new HookRule("HTTP", "*", "doFilter",
                "javax/servlet/http/HttpServletRequest",
                HTTP_HANDLER, "onServiceExit",
                "()V",
                "EXIT", false),

        // ========== SOURCE 规则 ==========
        // 匹配方式：不硬编码类名，检测方法名+描述符精确匹配
        // className="*" 表示动态检测（任何含对应方法的类都会被匹配）
        new HookRule("SOURCE", "*", "getParameter",
                "(Ljava/lang/String;)Ljava/lang/String;",
                SOURCE_HANDLER, "onGetParameterExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V",
                "EXIT", false),
        new HookRule("SOURCE", "*", "getHeader",
                "(Ljava/lang/String;)Ljava/lang/String;",
                SOURCE_HANDLER, "onGetHeaderExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V",
                "EXIT", false),
        new HookRule("SOURCE", "*", "resolveName",
                "(Ljava/lang/String;Lorg/springframework/core/MethodParameter;Lorg/springframework/web/context/request/NativeWebRequest;)Ljava/lang/Object;",
                SOURCE_HANDLER, "onResolveNameExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V",
                "EXIT", false),

        // ========== PROPAGATOR 规则 ==========
        new HookRule("PROPAGATOR", "java/lang/String", "concat",
                "(Ljava/lang/String;)Ljava/lang/String;",
                PROPAGATOR_HANDLER, "onConcatExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                "EXIT", false),
        new HookRule("PROPAGATOR", "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                PROPAGATOR_HANDLER, "onStringBuilderAppendExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                "EXIT", false),
        new HookRule("PROPAGATOR", "java/lang/StringBuilder", "append",
                "(Ljava/lang/Object;)Ljava/lang/StringBuilder;",
                PROPAGATOR_HANDLER, "onStringBuilderAppendExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                "EXIT", false),
        new HookRule("PROPAGATOR", "java/lang/StringBuffer", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuffer;",
                PROPAGATOR_HANDLER, "onStringBufferAppendExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                "EXIT", false),
        new HookRule("PROPAGATOR", "java/net/URLDecoder", "decode",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                PROPAGATOR_HANDLER, "onUrlDecodeExit",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                "EXIT", true),

        // ========== SINK 规则 ==========
        new HookRule("SINK", "java/lang/Runtime", "exec",
                "(Ljava/lang/String;)Ljava/lang/Process;",
                SINK_HANDLER, "onExecEnter",
                "(Ljava/lang/Object;)V",
                "ENTER", false),
        new HookRule("SINK", "java/lang/ProcessBuilder", "start",
                "()Ljava/lang/Process;",
                SINK_HANDLER, "onProcessBuilderStartEnter",
                "(Ljava/lang/Object;)V",
                "ENTER", false)
    ));

    // ========================= Retransform 目标类 =========================
    // 这些 JDK 核心类在 Agent 启动时可能已被加载，需要通过 retransform 重新插桩
    // 使用 Java 全限定名（java.lang.Runtime），因为 inst.getAllLoadedClasses() 返回的是这种格式
    private static final List<String> RETRANSFORM_CLASSES = Collections.unmodifiableList(Arrays.asList(
            "java.lang.Runtime",        // Sink
            "java.lang.ProcessBuilder",  // Sink
            "java.lang.String",          // Propagator
            "java.lang.StringBuilder",   // Propagator
            "java.lang.StringBuffer",    // Propagator
            "java.net.URLDecoder"        // Propagator
    ));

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

    /**
     * 查找匹配的 Source 规则
     * Source 规则不限定 className（className="*"），只按方法名+描述符精确匹配
     */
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

    /**
     * 查找匹配的 Propagator 规则
     * Propagator 规则需要 className+methodName+descriptor 三重精确匹配
     */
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

    /**
     * 查找匹配的 Sink 规则
     * Sink 规则需要 className+methodName+descriptor 三重精确匹配
     */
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
