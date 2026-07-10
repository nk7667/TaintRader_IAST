package com.agentlab.test;

/**
 * 阶段 2 测试应用 —— 验证 RaspProtector 检测与阻断
 *
 * 测试场景：
 * 1. 正常 ping → 白名单放行
 * 2. 命令注入 ;whoami → 阻断
 * 3. 关闭防御后 → 仅监控不阻断
 *
 * 运行：
 *   java -javaagent:target/javaagent-asm-lab-stage2-1.0-SNAPSHOT.jar
 *        -cp target/test-classes com.agentlab.test.TestApp
 */
public class TestApp {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Stage2 TestApp 启动 ===\n");

        // 场景 1：正常 ping，白名单放行
        System.out.println("--- 场景 1: ping 127.0.0.1（白名单放行）---");
        try {
            new ProcessBuilder("ping", "-n", "1", "127.0.0.1").start().waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        // 场景 2：命令注入，应被阻断
        System.out.println("\n--- 场景 2: ping 127.0.0.1; whoami（应被阻断）---");
        try {
            new ProcessBuilder("cmd", "/c", "ping 127.0.0.1 & whoami").start().waitFor();
        } catch (SecurityException e) {
            System.out.println(">>> 阻断成功: " + e.getMessage());
        }

        // 场景 3：关闭防御，仅监控
        System.out.println("\n--- 场景 3: 关闭防御后执行恶意命令（仅监控）---");
        System.setProperty("rasp.defense.enabled", "false");
        try {
            new ProcessBuilder("cmd", "/c", "ping 127.0.0.1 & whoami").start().waitFor();
            System.out.println(">>> 命令执行完成（防御关闭，未阻断）");
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        // 恢复防御
        System.setProperty("rasp.defense.enabled", "true");

        System.out.println("\n=== Stage2 TestApp 结束 ===");
    }
}
