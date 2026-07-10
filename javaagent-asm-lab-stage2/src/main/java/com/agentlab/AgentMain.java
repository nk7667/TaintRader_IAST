package com.agentlab;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.jar.JarFile;

/**
 * 阶段 2 Agent 入口
 *
 * 关键改进（相比阶段 1）：
 * 1. appendToBootstrapClassLoaderSearch → 解决 RaspProtector 类可见性
 * 2. Transformer 作为独立外部类 → 避免匿名内部类导致的类加载冲突
 * 3. 注入 RaspProtector.checkCommand() 调用
 */
public class AgentMain {

    public static void premain(String agentArgs, Instrumentation inst) {
        System.out.println("[Agent Stage2] premain 启动, args=" + agentArgs);

        // ★ 关键：将 Agent Jar 加入 Bootstrap ClassLoader 搜索路径
        // 注意：这会同时让 Bootstrap 加载 AgentMain 本身，
        // 因此 Transformer 必须是独立外部类，不能用匿名内部类！
        try {
            String jarPath = AgentMain.class
                    .getProtectionDomain()
                    .getCodeSource()
                    .getLocation()
                    .getPath();
            inst.appendToBootstrapClassLoaderSearch(new JarFile(jarPath));
            System.out.println("[Agent Stage2] Agent Jar 已加入 Bootstrap 搜索路径: " + jarPath);
        } catch (Exception e) {
            System.err.println("[Agent Stage2] 加入 Bootstrap 搜索路径失败: " + e.getMessage());
        }

        // 注册 Transformer（独立外部类，避免类加载冲突）
        inst.addTransformer(new StartTransformer());
        System.out.println("[Agent Stage2] Transformer 注册完成");
    }
}
