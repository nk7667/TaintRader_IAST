package com.agentlab;

/**
 * RASP 检测逻辑（阶段 3 增强版）
 *
 * 新增（相比阶段 2）：
 * 1. setDefenseEnabled() → 支持 HTTP 端点切换
 * 2. getStackTrace() → 阻断时保留完整调用栈
 */
public class RaspProtector {

    private static volatile boolean defenseEnabled = true;

    public static boolean isDefenseEnabled() {
        return defenseEnabled;
    }

    public static void setDefenseEnabled(boolean enabled) {
        defenseEnabled = enabled;
        System.out.println("[RASP] 防御已" + (enabled ? "开启" : "关闭"));
    }

    /**
     * 检查命令安全性。逻辑与阶段 2 一致：白名单 > 危险字符 > 阻断/监控
     */
    public static void checkCommand(String cmd) {
        if (cmd == null || cmd.isEmpty()) {
            return;
        }

        // ① 白名单
        if (cmd.startsWith("ping")) {
            System.out.println("[RASP] PASSED: " + cmd);
            return;
        }

        // ② 危险字符
        boolean malicious = cmd.contains(";") || cmd.contains("|") || cmd.contains("&");

        if (!malicious) {
            System.out.println("[RASP] PASSED: " + cmd);
            return;
        }

        if (isDefenseEnabled()) {
            // ③ 阻断 + 完整调用栈
            SecurityException ex = new SecurityException("RASP 已阻断恶意命令: " + cmd);
            System.out.println("[RASP] BLOCKED: " + cmd);
            ex.printStackTrace(System.out);
            throw ex;
        } else {
            System.out.println("[RASP] MONITORED (防御关闭): " + cmd);
        }
    }
}
