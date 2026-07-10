package com.agentlab;

import com.sun.net.httpserver.HttpServer;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.jar.JarFile;

/**
 * 阶段 3 Agent 入口
 *
 * 新增（相比阶段 2）：
 * 1. agentmain → 支持运行时动态 Attach
 * 2. HTTP 端点 → /rasp/status 查看状态，/rasp/toggle 切换防御
 * 3. 同时 Hook ProcessBuilder + Runtime.exec
 */
public class AgentMain {

    private static final int HTTP_PORT = 17777;

    /**
     * JVM 启动时通过 -javaagent 加载
     */
    public static void premain(String agentArgs, Instrumentation inst) {
        System.out.println("[Agent Stage3] premain 启动, args=" + agentArgs);
        init(inst);
    }

    /**
     * JVM 运行时通过 Attach API 动态加载
     */
    public static void agentmain(String agentArgs, Instrumentation inst) {
        System.out.println("[Agent Stage3] agentmain 被调用, args=" + agentArgs);
        init(inst);

        // ★ agentmain 的关键：对已加载的类重新 transform
        try {
            // 遍历所有已加载的类，找到目标类进行 retransform
            for (Class<?> clazz : inst.getAllLoadedClasses()) {
                String name = clazz.getName();
                if ("java.lang.ProcessBuilder".equals(name)
                        || "java.lang.Runtime".equals(name)) {
                    try {
                        inst.retransformClasses(clazz);
                        System.out.println("[Agent Stage3] 已重新转换: " + name);
                    } catch (Exception e) {
                        System.err.println("[Agent Stage3] 重新转换失败 " + name + ": " + e.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[Agent Stage3] retransform 失败: " + e.getMessage());
        }
    }

    private static void init(Instrumentation inst) {
        // 1. Bootstrap ClassLoader 可见性
        try {
            String jarPath = AgentMain.class
                    .getProtectionDomain()
                    .getCodeSource()
                    .getLocation()
                    .getPath();
            inst.appendToBootstrapClassLoaderSearch(new JarFile(jarPath));
            System.out.println("[Agent Stage3] Agent Jar 已加入 Bootstrap 搜索路径");
        } catch (Exception e) {
            System.err.println("[Agent Stage3] Bootstrap 搜索路径失败: " + e.getMessage());
        }

        // 2. 注册 Transformer
        inst.addTransformer(new StartTransformer(), true);
        System.out.println("[Agent Stage3] Transformer 注册完成");

        // 3. 启动 HTTP 端点
        startHttpEndpoint();
    }

    // ========== HTTP 热开关 ==========

    private static void startHttpEndpoint() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(HTTP_PORT), 0);

            // GET /rasp/status → 查看当前状态
            server.createContext("/rasp/status", exchange -> {
                String enabled = RaspProtector.isDefenseEnabled() ? "ENABLED" : "DISABLED";
                String body = "{\"defense\":\"" + enabled + "\",\"port\":" + HTTP_PORT + "}";
                byte[] bytes = body.getBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });

            // POST /rasp/toggle?enabled=true|false → 切换防御
            server.createContext("/rasp/toggle", exchange -> {
                String query = exchange.getRequestURI().getQuery();
                if (query != null && query.contains("enabled=false")) {
                    RaspProtector.setDefenseEnabled(false);
                } else {
                    RaspProtector.setDefenseEnabled(true);
                }
                String body = "{\"defense\":\""
                        + (RaspProtector.isDefenseEnabled() ? "ENABLED" : "DISABLED")
                        + "\"}";
                byte[] bytes = body.getBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });

            server.setExecutor(null); // 使用默认 executor
            server.start();
            System.out.println("[Agent Stage3] HTTP 端点已启动: http://localhost:" + HTTP_PORT);
        } catch (IOException e) {
            System.err.println("[Agent Stage3] HTTP 端点启动失败: " + e.getMessage());
        }
    }
}
