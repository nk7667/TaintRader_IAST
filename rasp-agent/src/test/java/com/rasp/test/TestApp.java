package com.rasp.test;

public class TestApp {

    public static void main(String[] args) throws Exception {
        System.out.println("=== RASP Agent TestApp ===\n");

        // 场景 1: ProcessBuilder ping
        System.out.println("--- 场景 1: ProcessBuilder ping（白名单）---");
        try {
            new ProcessBuilder("ping", "-n", "1", "127.0.0.1").start().waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        // 场景 2: ProcessBuilder 命令注入
        System.out.println("\n--- 场景 2: ProcessBuilder 命令注入（应阻断）---");
        try {
            new ProcessBuilder("cmd", "/c", "echo hello & whoami").start().waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功");
        }

        // 场景 3: Runtime.exec(String) ping
        System.out.println("\n--- 场景 3: Runtime.exec(String) ping（白名单）---");
        try {
            Runtime.getRuntime().exec("ping -n 1 127.0.0.1").waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        // 场景 4: Runtime.exec(String) 注入
        System.out.println("\n--- 场景 4: Runtime.exec(String) 注入（应阻断）---");
        try {
            Runtime.getRuntime().exec("cmd /c echo hello & whoami").waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功");
        }

        // 场景 5: Runtime.exec(String[]) 注入
        System.out.println("\n--- 场景 5: Runtime.exec(String[]) 注入（应阻断）---");
        try {
            Runtime.getRuntime().exec(new String[]{"cmd", "/c", "echo hello & whoami"}).waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功");
        }

        System.out.println("\n--- HTTP 端点 ---");
        System.out.println("GET  http://localhost:17777/rasp/status");
        System.out.println("POST http://localhost:17777/rasp/toggle?enabled=false");

        System.out.println("\n=== RASP Agent TestApp 结束 ===");
        System.out.println("程序保持运行 60 秒，可以测试 HTTP 端点和 agentmain");
        Thread.sleep(60000);
    }
}