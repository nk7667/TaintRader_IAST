package com.rasp.test;

/**
 * 测试三个新增的绕过防护 Hook
 */
public class AntiBypassTest {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Anti-Bypass Test ===\n");

        // 测试 1：表达式注入检测（只监控不阻断）
        System.out.println("--- 测试 1: 表达式注入 MONITOR ---");
        testExpression("1 + 1", false);
        testExpression("Runtime.getRuntime().exec('id')", true);
        testExpression("var pb = new ProcessBuilder('ls')", true);

        // 测试 2：Class.forName 黑名单检测
        System.out.println("\n--- 测试 2: Class.forName BLOCK ---");
        testClassLoading("java.lang.String", false);
        testClassLoading("java.lang.Runtime", true);

        // 测试 3：Thread.start 监控
        System.out.println("\n--- 测试 3: Thread.start MONITOR ---");
        testThreadStart("main");

        // 测试 4：命令执行仍然正常
        System.out.println("\n--- 测试 4: 已有命令执行 Hook 仍正常 ---");
        try {
            new ProcessBuilder("ping", "-n", "1", "127.0.0.1").start().waitFor();
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        System.out.println("\n=== Anti-Bypass Test 结束 ===");
    }

    static void testExpression(String script, boolean expectDetected) {
        System.out.println("  脚本: " + script);
        com.rasp.RaspProtector.checkExpression(script);
        if (expectDetected) {
            System.out.println("  => 期望检测到危险模式");
        }
    }

    static void testClassLoading(String className, boolean expectBlocked) {
        try {
            com.rasp.RaspProtector.checkClassLoading(className);
            if (expectBlocked) {
                System.out.println("  !!! 未阻断: " + className);
            } else {
                System.out.println("  => 放行: " + className);
            }
        } catch (SecurityException e) {
            if (expectBlocked) {
                System.out.println("  >>> 已阻断: " + e.getMessage());
            } else {
                System.out.println("  !!! 意外阻断: " + e.getMessage());
            }
        }
    }

    static void testThreadStart(String callerName) {
        com.rasp.RaspProtector.checkThreadStart(callerName);
        System.out.println("  => MONITOR: 线程 " + callerName + " 启动");
    }
}