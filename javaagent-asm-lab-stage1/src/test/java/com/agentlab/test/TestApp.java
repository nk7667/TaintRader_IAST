package com.agentlab.test;

/**
 * 测试目标应用 —— 验证 Agent 是否成功插桩 ProcessBuilder.start()
 *
 * 运行时需要加 -javaagent 参数:
 *   java -javaagent:target/javaagent-asm-lab-1.0-SNAPSHOT.jar com.agentlab.test.TestApp
 */
public class TestApp {

    public static void main(String[] args) throws Exception {
        System.out.println("=== TestApp 启动 ===");

        // 触发 ProcessBuilder 加载 & start() 调用
        ProcessBuilder pb = new ProcessBuilder("cmd", "/c", "echo hello");
        System.out.println(">>> 即将调用 ProcessBuilder.start() ...");
        Process process = pb.start();
        process.waitFor();

        System.out.println("=== TestApp 结束 ===");
    }
}
