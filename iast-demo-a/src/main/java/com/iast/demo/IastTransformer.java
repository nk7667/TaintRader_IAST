package com.iast.demo;

import com.iast.demo.hook.*;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

/**
 * IAST Transformer 路由 —— 根据类名和方法名分发给对应的 Hook Transformer
 *
 * A3 升级：
 * - Http：不再硬编码类名，而是检测方法描述符含 HttpServletRequest
 * - Source：不再硬编码类名，而是检测方法名 getParameter/getHeader
 * - Propagator：增加了 StringBuilder 和 StringBuffer
 * - Sink：不变
 * - 跳过自身包和 native 方法
 */
public class IastTransformer implements ClassFileTransformer {

    @Override
    public byte[] transform(ClassLoader loader, String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer) {

        // ★ 守卫 1：跳过自身包（避免递归 Hook）
        if (className.startsWith("com/iast/demo")) return null;

        // ========== Http 插桩点 ==========
        // 匹配方式：类实现了 Servlet/Filter，方法描述符含 HttpServletRequest
        // 不硬编码类名——Spring Boot 的 DispatcherServlet 等也会被匹配
        if (HttpTransformer.isTargetClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 Http 目标类: " + className + ", loader=" + loader);
            return HttpTransformer.transform(classfileBuffer);
        }

        // ========== Source 插桩点 ==========
        // 匹配方式：类含 getParameter/getHeader 方法（实现 HttpServletRequest 的类）
        if (SourceTransformer.isTargetClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 Source 目标类: " + className + ", loader=" + loader);
            return SourceTransformer.transform(classfileBuffer);
        }

        // ========== Propagator 插桩点 ==========
        // 目标：java.lang.String / java.lang.StringBuilder / java.lang.StringBuffer
        // Bootstrap 类，loader=null
        if (PropagatorTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 Propagator 目标类: " + className + ", loader=" + loader);
            return PropagatorTransformer.transform(classfileBuffer);
        }

        // ========== Sink 插桩点 ==========
        // 目标：java.lang.Runtime / java.lang.ProcessBuilder（Bootstrap 类）
        if (SinkTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 Sink 目标类: " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        // ========== SQL Sink 插桩点 ==========
        // 目标：任何实现了 java.sql.Statement 的类（含 executeQuery(String) 方法）
        if (SinkTransformer.isStatementClass(className, classfileBuffer)) {
            System.out.println("[IAST Agent] 拦截到 Sink 目标类(Statement): " + className + ", loader=" + loader);
            return SinkTransformer.transform(classfileBuffer);
        }

        // ========== Sanitizer 插桩点 ==========
        // 目标：java.lang.Integer / java.lang.Long（Bootstrap 类）
        if (SanitizerTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 Sanitizer 目标类: " + className + ", loader=" + loader);
            return SanitizerTransformer.transform(classfileBuffer);
        }

        // ========== Thread Transfer 插桩点 ==========
        // 目标：java.lang.Thread（Bootstrap 类）—— 跨线程污点传递
        if (ThreadTransferTransformer.isTargetClass(className)) {
            System.out.println("[IAST Agent] 拦截到 ThreadTransfer 目标类: " + className + ", loader=" + loader);
            return ThreadTransferTransformer.transform(classfileBuffer);
        }

        return null;
    }
}
