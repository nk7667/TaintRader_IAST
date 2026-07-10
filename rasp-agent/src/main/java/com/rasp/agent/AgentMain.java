package com.rasp.agent;

import com.rasp.RaspProtector;
import com.sun.net.httpserver.HttpServer;
import java.lang.instrument.Instrumentation;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.jar.JarFile;

public class AgentMain {

    private static final int HTTP_PORT = 17777;
    private static volatile Thread hotReloadThread;

    public static void premain(String agentArgs, Instrumentation inst) {
        System.out.println("[RASP Agent] premain 启动");
        init(inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        System.out.println("[RASP Agent] agentmain 被调用");
        init(inst);

        for (Class<?> clazz : inst.getAllLoadedClasses()) {
            String name = clazz.getName();
            if ("java.lang.ProcessBuilder".equals(name)
                    || "java.lang.Runtime".equals(name)
                    || "java.io.ObjectInputStream".equals(name)) {
                try {
                    inst.retransformClasses(clazz);
                    System.out.println("[RASP Agent] 已重新转换: " + name);
                } catch (Exception e) {
                    System.err.println("[RASP Agent] 重新转换失败 " + name + ": " + e.getMessage());
                }
            }
        }
    }

    private static void init(Instrumentation inst) {
        // Bootstrap 可见性
        try {
            String jarPath = AgentMain.class.getProtectionDomain()
                    .getCodeSource().getLocation().getPath();
            inst.appendToBootstrapClassLoaderSearch(new JarFile(jarPath));
            System.out.println("[RASP Agent] Agent Jar 已加入 Bootstrap 搜索路径");
        } catch (Exception e) {
            System.err.println("[RASP Agent] Bootstrap 搜索路径失败: " + e.getMessage());
        }

        // 从 JSON 加载规则配置
        String configPath = System.getProperty("rasp.config.path", "rasp-rules.json");
        RaspProtector.initFromConfig(configPath);

        inst.addTransformer(new StartTransformer(), true);
        System.out.println("[RASP Agent] Transformer 注册完成");

        startHotReload(configPath);
        startHttpEndpoint();
    }

    /**
     * 后台线程每 10 秒检查配置文件是否变化，变化则自动重新加载规则。
     */
    private static void startHotReload(String configPath) {
        hotReloadThread = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    Thread.sleep(10_000);
                    RaspProtector.reloadRules();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }, "rasp-hot-reload");
        hotReloadThread.setDaemon(true);
        hotReloadThread.start();
        System.out.println("[RASP Agent] 热加载已启动（每 10s 检查 " + configPath + "）");
    }

    private static void startHttpEndpoint() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(HTTP_PORT), 0);

            server.createContext("/rasp/status", exchange -> {
                String enabled = RaspProtector.isDefenseEnabled() ? "ENABLED" : "DISABLED";
                String body = "{\"defense\":\"" + enabled + "\"}";
                byte[] bytes = body.getBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });

            server.createContext("/rasp/toggle", exchange -> {
                String query = exchange.getRequestURI().getQuery();
                boolean enable = query == null || !query.contains("enabled=false");
                RaspProtector.setDefenseEnabled(enable);
                String body = "{\"defense\":\""
                        + (RaspProtector.isDefenseEnabled() ? "ENABLED" : "DISABLED") + "\"}";
                byte[] bytes = body.getBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });

            server.createContext("/rasp/reload", exchange -> {
                RaspProtector.reloadRules();
                String body = "{\"reload\":\"ok\"}";
                byte[] bytes = body.getBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });

            server.setExecutor(null);
            server.start();
            System.out.println("[RASP Agent] HTTP 端点: http://localhost:" + HTTP_PORT);
        } catch (IOException e) {
            System.err.println("[RASP Agent] HTTP 端点启动失败: " + e.getMessage());
        }
    }
}