package com.iast.demo;

import com.iast.demo.core.ReportUploader;
import com.iast.demo.rule.HookRuleRegistry;
import com.iast.demo.util.AgentEarlyLog;

import java.lang.instrument.Instrumentation;
import java.util.List;
import java.util.jar.JarFile;

/**
 * IAST Agent 入口
 *
 * A3 升级：
 * - 增加 StringBuilder/StringBuffer retransform
 * - 增加 native 方法守卫
 * - 删除了模拟类（Agent 不再包含 servlet/ 目录）
 */
public class IastAgentMain {

    public static void premain(String agentArgs, Instrumentation inst) throws Exception {
        AgentEarlyLog.write("[IAST Agent] premain 启动, args=" + agentArgs);
        System.out.println("[IAST Agent] premain 启动, args=" + agentArgs);

        // 步骤1：appendToBootstrapClassLoaderSearch（必须先于配置初始化，避免类加载器隔离）
        // 若 init() 在 appendToBootstrap 之前执行，AgentConfig 会被 System CL 加载并初始化；
        // 而 IastTransformer 在 appendToBootstrap 之后被 Bootstrap CL 加载，引用的是
        // Bootstrap CL 的 AgentConfig（未初始化，appPackages=[]），导致配置丢失。
        String jarPath = IastAgentMain.class
                .getProtectionDomain()
                .getCodeSource()
                .getLocation()
                .getPath();
        inst.appendToBootstrapClassLoaderSearch(new JarFile(jarPath));
        AgentEarlyLog.write("[IAST Agent] Agent Jar 已加入 Bootstrap 搜索路径");
        System.out.println("[IAST Agent] Agent Jar 已加入 Bootstrap 搜索路径");

        // 步骤0：初始化配置并从 JSON 加载 Hook 规则（在 appendToBootstrap 之后，
        // 确保使用 Bootstrap CL 的类进行初始化，与 IastTransformer 所见一致）
        AgentConfig.init();
        HookRuleRegistry.init();

        // 步骤2：注册 Transformer（独立外部类，支持 retransform）
        inst.addTransformer(new IastTransformer(), true);
        AgentEarlyLog.write("[IAST Agent] Transformer 注册完成");
        System.out.println("[IAST Agent] Transformer 注册完成");

        // 步骤3：对已加载的 JDK 核心类执行 retransform
        retransformLoadedClasses(inst);

        // 启动远程上报
        ReportUploader.init();
        if (ReportUploader.isEnabled()) {
            String appName = System.getProperty("iast.app.name", "unknown");
            String hostname = "";
            try {
                hostname = java.net.InetAddress.getLocalHost().getHostName();
            } catch (Exception ignored) {}
            int pid = 0;
            try {
                String runtimeName = java.lang.management.ManagementFactory.getRuntimeMXBean().getName();
                pid = Integer.parseInt(runtimeName.split("@")[0]);
            } catch (Exception ignored) {}
            ReportUploader.registerAgent(appName, hostname, pid);

            // 启动心跳线程
            Thread heartbeatThread = new Thread(() -> {
                while (true) {
                    try {
                        Thread.sleep(30000);
                        ReportUploader.sendHeartbeat();
                    } catch (InterruptedException e) {
                        break;
                    }
                }
            }, "iast-heartbeat-thread");
            heartbeatThread.setDaemon(true);
            heartbeatThread.start();
        }
    }

    public static void agentmain(String agentArgs, Instrumentation inst) throws Exception {
        premain(agentArgs, inst);
    }

    /**
     * 对已加载的类执行 retransform
     * 1. 从 HookRuleRegistry 读取目标类列表（固定类名匹配）
     * 2. 动态扫描 Statement/PreparedStatement/HttpURLConnection/SAXParser/DocumentBuilder 实现类
     */
    private static void retransformLoadedClasses(Instrumentation inst) {
        try {
            List<String> retransformTargets = HookRuleRegistry.getRetransformClasses();
            AgentEarlyLog.write("[IAST DEBUG] retransformTargets count=" + retransformTargets.size() + ", targets=" + retransformTargets);
            boolean jdbcTemplateSeenInFirstPass = false;
            boolean jdbcTemplateAddedToRetransformTargets = false;
            boolean jdbcTemplateSeenInSecondPass = false;
            int fixedRetransformCount = 0;
            int skippedNotModifiable = 0;

            // 第一轮：固定类名 retransform
            for (Class<?> clazz : inst.getAllLoadedClasses()) {
                String name = clazz.getName();
                if ("org.springframework.jdbc.core.JdbcTemplate".equals(name)) {
                    jdbcTemplateSeenInFirstPass = true;
                    AgentEarlyLog.write("[IAST DEBUG] loaded class JdbcTemplate seen in first pass, modifiable=" + inst.isModifiableClass(clazz) + ", loader=" + clazz.getClassLoader());
                    System.out.println("[IAST DEBUG] loaded class JdbcTemplate seen in first pass, modifiable=" + inst.isModifiableClass(clazz) + ", loader=" + clazz.getClassLoader());
                }
                // 诊断：记录关键 retransform 目标
                if ("javax.servlet.http.Cookie".equals(name) || "java.util.HashMap".equals(name)
                        || "java.util.ArrayList".equals(name) || name.contains("Connection")) {
                    AgentEarlyLog.write("[IAST DEBUG] retransform first pass: class=" + name + ", inTargets=" + retransformTargets.contains(name) + ", modifiable=" + inst.isModifiableClass(clazz) + ", loader=" + clazz.getClassLoader());
                }
                if (!AgentConfig.shouldRetransformClass(name)) {
                    continue;
                }
                if (retransformTargets.contains(name) && inst.isModifiableClass(clazz)) {
                    try {
                        inst.retransformClasses(clazz);
                        fixedRetransformCount++;
                        System.out.println("[IAST Agent] 已对 " + name + " 执行 retransform");
                        if ("javax.servlet.http.Cookie".equals(name) || "java.util.HashMap".equals(name)
                                || "java.util.ArrayList".equals(name) || name.contains("Connection")) {
                            AgentEarlyLog.write("[IAST DEBUG] retransform SUCCESS: " + name);
                        }
                    } catch (Exception e) {
                        AgentEarlyLog.write("[IAST DEBUG] retransform FAILED: " + name + " -> " + e.getClass().getName() + ": " + e.getMessage());
                        System.out.println("[IAST Agent] retransform " + name + " 失败: " + e.getMessage());
                    }
                } else if (retransformTargets.contains(name) && !inst.isModifiableClass(clazz)) {
                    skippedNotModifiable++;
                    if ("javax.servlet.http.Cookie".equals(name) || "java.util.HashMap".equals(name)) {
                        AgentEarlyLog.write("[IAST DEBUG] retransform SKIPPED (not modifiable): " + name);
                    }
                }
            }
            AgentEarlyLog.write("[IAST DEBUG] retransform first pass done: fixed=" + fixedRetransformCount + ", skippedNotModifiable=" + skippedNotModifiable);

            // 第二轮：动态特征匹配 retransform
            for (Class<?> clazz : inst.getAllLoadedClasses()) {
                String name = clazz.getName();
                if ("org.springframework.jdbc.core.JdbcTemplate".equals(name)) {
                    jdbcTemplateSeenInSecondPass = true;
                    AgentEarlyLog.write("[IAST DEBUG] loaded class JdbcTemplate seen in second pass, modifiable=" + inst.isModifiableClass(clazz) + ", loader=" + clazz.getClassLoader());
                    System.out.println("[IAST DEBUG] loaded class JdbcTemplate seen in second pass, modifiable=" + inst.isModifiableClass(clazz) + ", loader=" + clazz.getClassLoader());
                }
                if (!AgentConfig.shouldRetransformClass(name)) {
                    continue;
                }
                if (!inst.isModifiableClass(clazz)) {
                    continue;
                }

                // 跳过已 retransform 的类
                if (retransformTargets.contains(name)) {
                    continue;
                }

                // 动态检测 Statement/PreparedStatement 实现类
                if (AgentConfig.isFeatureEnabled("sql-sink")) {
                    try {
                        if (java.sql.Statement.class.isAssignableFrom(clazz)
                                && !java.sql.Statement.class.equals(clazz)
                                && !java.sql.PreparedStatement.class.equals(clazz)
                                && !clazz.isInterface()
                                && !java.lang.reflect.Modifier.isAbstract(clazz.getModifiers())) {
                            inst.retransformClasses(clazz);
                            System.out.println("[IAST Agent] 动态 retransform Statement 实现类: " + name);
                        }
                    } catch (NoClassDefFoundError e) {
                        // JDBC接口未加载，跳过
                    }
                }

                // 动态检测 HttpURLConnection 子类
                try {
                    if (java.net.HttpURLConnection.class.isAssignableFrom(clazz)
                            && !java.net.HttpURLConnection.class.equals(clazz)
                            && !clazz.isInterface()
                            && !java.lang.reflect.Modifier.isAbstract(clazz.getModifiers())) {
                        inst.retransformClasses(clazz);
                        System.out.println("[IAST Agent] 动态 retransform HttpURLConnection 子类: " + name);
                    }
                } catch (NoClassDefFoundError e) {
                    // HttpURLConnection未加载，跳过
                }

                // 动态检测 SpEL ExpressionParser 实现类（包括抽象父类 TemplateAwareExpressionParser）
                if (AgentConfig.isFeatureEnabled("spel-sink")) {
                    if (name.contains("SpelExpressionParser")
                            || name.contains("TemplateAwareExpressionParser")) {
                        if (!clazz.isInterface() && inst.isModifiableClass(clazz)) {
                            try {
                                inst.retransformClasses(clazz);
                                System.out.println("[IAST Agent] 动态 retransform SpEL Parser 类: " + name);
                            } catch (Exception e) {
                                System.out.println("[IAST Agent] retransform SpEL " + name + " 失败: " + e.getMessage());
                            }
                        }
                    }
                }

                // 动态检测 SAXParser/DocumentBuilder/XMLReader 子类
                if (AgentConfig.isFeatureEnabled("xxe-sink")) {
                    try {
                        if (javax.xml.parsers.SAXParser.class.isAssignableFrom(clazz)
                                && !javax.xml.parsers.SAXParser.class.equals(clazz)
                                && !clazz.isInterface()
                                && !java.lang.reflect.Modifier.isAbstract(clazz.getModifiers())) {
                            inst.retransformClasses(clazz);
                            System.out.println("[IAST Agent] 动态 retransform SAXParser 子类: " + name);
                        }
                        if (javax.xml.parsers.DocumentBuilder.class.isAssignableFrom(clazz)
                                && !javax.xml.parsers.DocumentBuilder.class.equals(clazz)
                                && !clazz.isInterface()
                                && !java.lang.reflect.Modifier.isAbstract(clazz.getModifiers())) {
                            inst.retransformClasses(clazz);
                            System.out.println("[IAST Agent] 动态 retransform DocumentBuilder 子类: " + name);
                        }
                    } catch (NoClassDefFoundError e) {
                        // XML解析器接口未加载，跳过
                    }
                    // 动态检测 XMLReader 实现类
                    try {
                        if (org.xml.sax.XMLReader.class.isAssignableFrom(clazz)
                                && !org.xml.sax.XMLReader.class.equals(clazz)
                                && !clazz.isInterface()
                                && !java.lang.reflect.Modifier.isAbstract(clazz.getModifiers())) {
                            inst.retransformClasses(clazz);
                            System.out.println("[IAST Agent] 动态 retransform XMLReader 实现类: " + name);
                        }
                    } catch (NoClassDefFoundError e) {
                        // XMLReader接口未加载，跳过
                    }
                }
            }
            AgentEarlyLog.write("[IAST DEBUG] retransform summary: jdbcTemplateSeenInFirstPass=" + jdbcTemplateSeenInFirstPass
                    + ", jdbcTemplateAddedToRetransformTargets=" + jdbcTemplateAddedToRetransformTargets
                    + ", jdbcTemplateSeenInSecondPass=" + jdbcTemplateSeenInSecondPass
                    + ", fixedRetransformCount=" + fixedRetransformCount);
        } catch (Exception e) {
            System.err.println("[IAST Agent] retransform 异常: " + e.getMessage());
            e.printStackTrace();
        }
    }
}