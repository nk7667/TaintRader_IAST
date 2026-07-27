package com.iast.demo;

import com.iast.demo.hook.*;
import com.iast.demo.util.AgentEarlyLog;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

/**
 * IAST Transformer 路由 —— 根据类名和方法名分发给对应的 Hook Transformer
 *
 * 路由顺序：
 * - AppPackage(应用包路径自动插桩) → Http → Source → Propagator → Sink(固定类名)
 * → Sanitizer(PreparedStatement) → Sink(Statement动态) → Sink(SSRF动态)
 * → Sink(XXE动态) → Sink(XMLReader动态) → Sink(SpEL动态) → Sanitizer(固定) → ThreadTransfer
 *
 * AppPackage 检查前置说明：仅匹配 -Diast.app.packages 配置的包前缀（如 org/owasp/benchmark/testcode），
 * 不会影响 Tomcat/Spring 框架类（Http/Source 目标），因为这些类不在应用包前缀范围内。
 */
public class IastTransformer implements ClassFileTransformer {

    @Override
    public byte[] transform(ClassLoader loader, String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer) {
        boolean isJdbcTemplate = "org/springframework/jdbc/core/JdbcTemplate".equals(className);
        try {
        if (isJdbcTemplate) {
            AgentEarlyLog.write("[IAST DEBUG] transform() called for JdbcTemplate, excluded=" + AgentConfig.isExcludedClass(className));
        }
        // 临时诊断：testcode 类的 transform() 调用情况
        if (className != null && className.startsWith("org/owasp/benchmark/testcode")) {
            System.out.println("[IAST DEBUG] transform() ENTRY testcode: " + className + ", excluded=" + AgentConfig.isExcludedClass(className) + ", appPackages=" + java.util.Arrays.toString(AgentConfig.getAppPackages()) + ", isAppPackage=" + PropagatorTransformer.isAppPackageClass(className));
        }
        if (AgentConfig.isExcludedClass(className)) return null;

        // 应用包路径自动插桩（工作线1）：对匹配 -Diast.app.packages 的类，
        // 自动将签名 (HttpServletRequest, String) → String 的方法插桩为 Propagator，
        // 修复 Benchmark 内部类传播链断裂。isAppPackageClass 内部已前置 propagator 开关检查。
        if (PropagatorTransformer.isAppPackageClass(className)) {
            System.out.println("[IAST Agent] 拦截到 App 包 Propagator 目标类: " + className + ", loader=" + loader);
            return PropagatorTransformer.transformForAppClass(classfileBuffer);
        }

        if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: before HttpTransformer check");
        if (HttpTransformer.isTargetClass(className, classfileBuffer)) {
            if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: matched by HttpTransformer!");
            System.out.println("[IAST Agent] 拦截到 Http 目标类: " + className + ", loader=" + loader);
            return HttpTransformer.transform(classfileBuffer, loader);
        }

        if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: before SourceTransformer check");
        if (SourceTransformer.isTargetClass(className, classfileBuffer)) {
            if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: matched by SourceTransformer!");
            System.out.println("[IAST Agent] 拦截到 Source 目标类: " + className + ", loader=" + loader);
            return SourceTransformer.transform(classfileBuffer, loader);
        }

        if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: before PropagatorTransformer check");
        if (AgentConfig.isFeatureEnabled("propagator") && PropagatorTransformer.isTargetClass(className)) {
            if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: matched by PropagatorTransformer!");
            System.out.println("[IAST Agent] 拦截到 Propagator 目标类: " + className + ", loader=" + loader);
            byte[] bytes = PropagatorTransformer.transform(classfileBuffer);
            // 链式应用 Sink 插桩：某些类（如 java/io/File）同时是 Propagator 和 Sink 目标，
            // 需要在 Propagator 处理后再应用 Sink，否则 Sink 方法（File.exists, File.<init>）不会被插桩
            if (SinkTransformer.isTargetClass(className)) {
                bytes = SinkTransformer.transform(bytes);
            } else if (SinkTransformer.isXPathClass(className, bytes)) {
                bytes = SinkTransformer.transform(bytes);
            }
            return bytes;
        }

        if (AgentConfig.isFeatureEnabled("propagator") && PropagatorTransformer.isEnumerationImplClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 Enumeration Propagator 目标类: " + className + ", loader=" + loader);
            return PropagatorTransformer.transform(classfileBuffer);
        }

        if (isJdbcTemplate) AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate: before SinkTransformer.isTargetClass check");
        if (SinkTransformer.isTargetClass(className)) {
            if (isJdbcTemplate) {
                AgentEarlyLog.write("[IAST DEBUG] SinkTransformer.isTargetClass matched JdbcTemplate, sql-sink=" + AgentConfig.isFeatureEnabled("sql-sink"));
            }
            if ("java/nio/file/Files".equals(className) && !AgentConfig.isFeatureEnabled("nio-path-sink")) {
                return null;
            }
            if (("org/springframework/expression/spel/standard/SpelExpressionParser".equals(className)
                    || "org/springframework/expression/spel/standard/TemplateAwareExpressionParser".equals(className))
                    && !AgentConfig.isFeatureEnabled("spel-sink")) {
                return null;
            }
            if (isJdbcTemplate) {
                AgentEarlyLog.write("[IAST DEBUG] transform hit JdbcTemplate class, calling SinkTransformer.transform");
            }
            System.out.println("[IAST Agent] 拦截到 Sink 目标类: " + className + ", loader=" + loader);
            byte[] result = SinkTransformer.transform(classfileBuffer);
            if (isJdbcTemplate) {
                AgentEarlyLog.write("[IAST DEBUG] SinkTransformer.transform returned, bytes=" + (result != null ? result.length : "null"));
            }
            return result;
        }

        if (AgentConfig.isFeatureEnabled("spel-sink") && SinkTransformer.isSpelParserClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 SpEL Sink 目标类(动态): " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SanitizerTransformer.isPreparedStatementClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 PreparedStatement Sanitizer 目标类: " + className + ", loader=" + loader);
            byte[] bytes = SanitizerTransformer.transform(classfileBuffer);
            if (AgentConfig.isFeatureEnabled("sql-sink")) {
                System.out.println("[IAST Agent] PreparedStatement 同时应用 Sink Transformer: " + className);
                bytes = SinkTransformer.transform(bytes);
            }
            return bytes;
        }

        if (AgentConfig.isFeatureEnabled("sql-sink") && SinkTransformer.isStatementClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 Sink 目标类(Statement): " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SinkTransformer.isJspWriterClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 JspWriter Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SinkTransformer.isPrintWriterClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 PrintWriter 子类 Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SinkTransformer.isXPathClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 XPath Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SinkTransformer.isHttpUrlConnectionClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 SSRF Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (AgentConfig.isFeatureEnabled("xxe-sink")
                && (SinkTransformer.isSaxParserClass(className, classfileBuffer)
                    || SinkTransformer.isDocumentBuilderClass(className, classfileBuffer))) {
            System.out.println("[IAST Agent] 拦截到 XXE Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (AgentConfig.isFeatureEnabled("xxe-sink") && SinkTransformer.isXmlReaderClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 XMLReader Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        if (SanitizerTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 Sanitizer 目标类: " + className + ", loader=" + loader);
            return SanitizerTransformer.transform(classfileBuffer);
        }

        if (AgentConfig.isFeatureEnabled("thread-transfer") && ThreadTransferTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 ThreadTransfer 目标类: " + className + ", loader=" + loader);
            return ThreadTransferTransformer.transform(classfileBuffer);
        }

        if (AgentConfig.isFeatureEnabled("thread-transfer") && ThreadTransferTransformer.isThreadPoolExecutorClass(className)) {
            System.out.println("[IAST Agent] 拦截到 ThreadPoolTransfer 目标类: " + className + ", loader=" + loader);
            return ThreadTransferTransformer.transform(classfileBuffer);
        }

        return null;
        } catch (Throwable t) {
            System.out.println("[IAST Agent] transform() EXCEPTION for class=" + className + ": " + t.getClass().getName() + ": " + t.getMessage());
            if (isJdbcTemplate) {
                AgentEarlyLog.write("[IAST DEBUG] JdbcTemplate transform() EXCEPTION: " + t.getClass().getName() + ": " + t.getMessage());
            }
            return null;
        }
    }
}
