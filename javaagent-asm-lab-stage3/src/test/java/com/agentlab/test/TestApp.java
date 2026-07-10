package com.agentlab.test;

/**
 * 阶段 3 测试应用 —— 覆盖 ProcessBuilder + Runtime.exec 所有场景
 *
 * 测试场景：
 * 1. ProcessBuilder ping → 白名单放行
 * 2. ProcessBuilder 命令注入 → 阻断
 * 3. Runtime.exec(String) ping → 白名单放行
 * 4. Runtime.exec(String) 注入 → 阻断
 * 5. Runtime.exec(String[]) 注入 → 阻断
 * 6. HTTP 端点关闭防御 → 仅监控
 * 7. HTTP 端点开启防御 → 恢复阻断
 */
public class TestApp {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Stage3 TestApp 启动 ===\n");

        // ========== 场景 1-2: ProcessBuilder ==========
        System.out.println("--- 场景 1: ProcessBuilder ping（白名单）---");
        try {
            new ProcessBuilder("ping", "-n", "1", "127.0.0.1").start().waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        System.out.println("\n--- 场景 2: ProcessBuilder 命令注入（应阻断）---");
        try {
            new ProcessBuilder("cmd", "/c", "echo hello & whoami").start().waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功: " + e.getMessage());
        }

        // ========== 场景 3-4: Runtime.exec(String) ==========
        System.out.println("\n--- 场景 3: Runtime.exec(String) ping（白名单）---");
        try {
            Runtime.getRuntime().exec("ping -n 1 127.0.0.1").waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        System.out.println("\n--- 场景 4: Runtime.exec(String) 注入（应阻断）---");
        try {
            Runtime.getRuntime().exec("cmd /c echo hello & whoami").waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功: " + e.getMessage());
        }

        // ========== 场景 5: Runtime.exec(String[]) ==========
        System.out.println("\n--- 场景 5: Runtime.exec(String[]) 注入（应阻断）---");
        try {
            Runtime.getRuntime().exec(new String[]{"cmd", "/c", "echo hello & whoami"}).waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功: " + e.getMessage());
        }

        // ========== 场景 6-7: HTTP 端点测试说明 ==========
        System.out.println("\n--- HTTP 端点说明 ---");
        System.out.println("GET  http://localhost:17777/rasp/status          → 查看防御状态");
        System.out.println("POST http://localhost:17777/rasp/toggle?enabled=false → 关闭防御");
        System.out.println("POST http://localhost:17777/rasp/toggle?enabled=true  → 开启防御");

        System.out.println("\n=== Stage3 TestApp 结束 ===");
        System.out.println("提示: 程序保持运行 60 秒，可以用 curl 测试 HTTP 端点");
        System.out.println("      也可以从另一个终端运行 Attacher 测试 agentmain");

        // 保持运行，方便测试 HTTP 端点和 agentmain
        Thread.sleep(60000);
    }
}