package com.agentlab;

/**
 * RASP 防御检测逻辑
 *
 * 检测规则：
 * 1. 白名单：命令以 "ping" 开头 → 放行
 * 2. 危险字符：包含 ; | && → 阻断
 * 3. 阻断方式：抛出 SecurityException
 */
public class RaspProtector {

    // 动态开关：可通过 System.setProperty("rasp.defense.enabled", "false") 关闭
    public static boolean isDefenseEnabled() {
        return !"false".equalsIgnoreCase(System.getProperty("rasp.defense.enabled", "true"));
    }

    /**
     * 检查命令是否安全。不安全时根据开关状态决定阻断或仅告警。
     */
    public static void checkCommand(String cmd) {
        if (cmd == null || cmd.isEmpty()) {
            return;
        }

        // 白名单：允许 ping 命令
        if (cmd.startsWith("ping")) {
            System.out.println("[RASP] PASSED: " + cmd);
            return;
        }

        // 危险字符检测：; | & && 都是命令注入常用分隔符
        boolean malicious = cmd.contains(";") || cmd.contains("|") || cmd.contains("&");

        if (!malicious) {
            System.out.println("[RASP] PASSED: " + cmd);
            return;
        }

        if (isDefenseEnabled()) {
            // 防御开启 → 阻断
            String msg = "[RASP] BLOCKED: " + cmd;
            System.out.println(msg);
            throw new SecurityException("RASP 已阻断恶意命令: " + cmd);
        } else {
            // 防御关闭 → 仅监控，抓取堆栈
            System.out.println("[RASP] MONITORED (防御关闭): " + cmd);
            new Exception("[RASP] 污点传播路径").printStackTrace();
        }
    }
}
