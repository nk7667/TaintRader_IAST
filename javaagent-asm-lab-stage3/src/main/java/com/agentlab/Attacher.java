package com.agentlab;

import com.sun.tools.attach.VirtualMachine;

/**
 * 运行时 Attach 工具 —— 独立运行，不依赖 Agent Jar
 *
 * 用法：
 *   1. 先通过 jps 找到目标 JVM 的 PID
 *   2. 运行: java -cp .;tools.jar com.agentlab.Attacher <PID> <agent-jar-path>
 *
 * 也可以在代码中自动查找 PID：
 *   jps -l 找到 TestApp 的 PID，然后 attach
 */
public class Attacher {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("用法: java Attacher <PID> <agent-jar-path>");
            System.out.println("示例: java Attacher 12345 target/javaagent-asm-lab-stage3-1.0-SNAPSHOT.jar");
            return;
        }

        String pid = args[0];
        String jarPath = args[1];

        System.out.println("[Attacher] 正在 Attach 到 PID: " + pid);
        VirtualMachine vm = VirtualMachine.attach(pid);

        System.out.println("[Attacher] 正在加载 Agent: " + jarPath);
        vm.loadAgent(jarPath);

        System.out.println("[Attacher] Agent 加载成功");
        vm.detach();
    }
}