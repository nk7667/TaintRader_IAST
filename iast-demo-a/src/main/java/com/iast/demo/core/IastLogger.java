package com.iast.demo.core;

/**
 * IAST 分级日志工具
 *
 * 通过 -Diast.log.level=DEBUG|INFO|WARN 控制日志输出量
 * - DEBUG: 输出所有传播细节（等同于原始 println 行为）
 * - INFO:  输出关键节点（污点标记、漏洞报告、HTTP 边界）
 * - WARN:  只输出异常和配置错误
 *
 * 默认 INFO，一次请求从 40+ 行日志降到 5-10 行
 *
 * 关键：所有输出方法都设置 inHandler=true 保护，
 * 防止日志字符串拼接触发 StringBuilder.append Propagator 回调，
 * 导致日志字符串（包含污点参数名）被误传播为污点。
 */
public class IastLogger {

    public enum Level {
        DEBUG(0), INFO(1), WARN(2);
        public final int value;
        Level(int value) { this.value = value; }
    }

    private static volatile Level currentLevel = Level.INFO;

    static {
        String prop = System.getProperty("iast.log.level");
        if (prop != null) {
            try {
                currentLevel = Level.valueOf(prop.toUpperCase());
            } catch (IllegalArgumentException e) {
                System.err.println("[IAST] 未知日志级别: " + prop + ", 使用默认 INFO");
            }
        }
    }

    public static boolean isDebugEnabled() {
        return currentLevel.value <= Level.DEBUG.value;
    }

    public static boolean isInfoEnabled() {
        return currentLevel.value <= Level.INFO.value;
    }

    /** DEBUG 级别：传播细节、Source 进入、Propagator 每次传播 */
    public static void debug(String msg) {
        if (currentLevel.value <= Level.DEBUG.value) {
            boolean wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                System.out.println(msg);
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
        }
    }

    /** INFO 级别：污点标记、漏洞报告、HTTP 边界、Source 标记结果 */
    public static void info(String msg) {
        if (currentLevel.value <= Level.INFO.value) {
            boolean wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                System.out.println(msg);
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
        }
    }

    /** WARN 级别：异常、配置错误 */
    public static void warn(String msg) {
        if (currentLevel.value <= Level.WARN.value) {
            boolean wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                System.err.println(msg);
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
        }
    }
}
