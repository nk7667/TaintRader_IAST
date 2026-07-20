package com.iast.demo;

import com.iast.demo.core.ReportUploader;
import com.iast.demo.rule.HookRuleRegistry;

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
        System.out.println("[IAST Agent] premain 启动, args=" + agentArgs);

        // 步骤0：初始化配置并从 JSON 加载 Hook 规则
        AgentConfig.init();
        HookRuleRegistry.init();

        // 步骤1：appendToBootstrapClassLoaderSearch
        String jarPath = IastAgentMain.class
                .getProtectionDomain()
                .getCodeSource()
                .getLocation()
                .getPath();
        inst.appendToBootstrapClassLoaderSearch(new JarFile(jarPath));
        System.out.println("[IAST Agent] Agent Jar 已加入 Bootstrap 搜索路径");

        // 步骤2：注册 Transformer（独立外部类，支持 retransform）
        inst.addTransformer(new IastTransformer(), true);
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
     * 从 HookRuleRegistry 读取目标类列表
     */
    private static void retransformLoadedClasses(Instrumentation inst) {
        try {
            List<String> retransformTargets = HookRuleRegistry.getRetransformClasses();
            for (Class<?> clazz : inst.getAllLoadedClasses()) {
                String name = clazz.getName();
                if (!AgentConfig.shouldRetransformClass(name)) {
                    continue;
                }
                if (retransformTargets.contains(name) && inst.isModifiableClass(clazz)) {
                    inst.retransformClasses(clazz);
                    System.out.println("[IAST Agent] 已对 " + name + " 执行 retransform");
                }
            }
        } catch (Exception e) {
            System.err.println("[IAST Agent] retransform 异常: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
