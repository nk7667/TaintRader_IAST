package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;

/**
 * Sanitizer Handler -- 净化器回调
 *
 * 当污点数据经过净化方法后，移除其污点标记。
 * 净化是指数据经过类型转换或安全处理后，不再具有注入风险。
 *
 * 当前实现的净化点：
 * - Integer.parseInt(String)：字符串转 int，数字无法构造注入
 * - Long.parseLong(String)：字符串转 long，同理
 * - PreparedStatement.setString(int, String)：参数化查询，消除 SQL 注入风险
 *
 * 净化逻辑：如果输入参数是污点，则移除其污点标记。
 * 注意：净化不是传播，而是消除。
 */
public class SanitizerHandler {

    /**
     * Integer.parseInt(String) 出口回调
     * @param input 原始字符串参数（可能带污点）
     * @param result parseInt 的返回值（int -> 这里用 Object 包装）
     */
    public static void onParseIntExit(Object input, Object result) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "Integer.parseInt");
    }

    /**
     * Long.parseLong(String) 出口回调
     */
    public static void onParseLongExit(Object input, Object result) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "Long.parseLong");
    }

    /**
     * PreparedStatement.setString(int, String) 出口回调
     * @param pstmt PreparedStatement 实例
     * @param value 设置的 String 参数值（可能带污点）
     */
    public static void onSetStringExit(Object pstmt, Object value) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(value, "PreparedStatement.setString");
    }

    /**
     * 核心净化逻辑：移除输入参数的污点标记
     */
    private static void sanitize(Object input, String sanitizerMethod) {
        if (input == null) return;

        if (TaintContext.isTainted(input)) {
            TaintContext.removeTaint(input);
            System.out.println("[IAST] Sanitizer净化污点: " + sanitizerMethod
                    + "(" + truncate(input.toString(), 50) + ")");
        }
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return null;
        return s.length() > maxLen ? s.substring(0, maxLen) + "..." : s;
    }
}
