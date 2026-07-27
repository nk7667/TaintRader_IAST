package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;

/**
 * Sanitizer Handler -- 净化器回调
 *
 * 当污点数据经过净化方法后，移除其污点标记。
 * 净化是指数据经过类型转换或安全处理后，不再具有注入风险。
 *
 * 当前实现的净化点：
 * - PreparedStatement.setString(int, String)：参数化查询，消除 SQL 注入风险
 * - PreparedStatement.setInt/setLong/setFloat/setDouble/setShort/setByte/setBoolean/setBigDecimal/setDate/setTimestamp：primitive/wrapper 参数天然安全
 * - PreparedStatement.setObject(int, Object)：参数化查询
 * - ESAPI Encoder.encodeForSQL/encodeForHTML/encodeForJavaScript：编码净化
 * - URLEncoder.encode(String, String)：URL 编码净化，消除 XSS 风险
 *
 * 净化逻辑：如果输入参数是污点，则移除其污点标记。
 * 注意：净化不是传播，而是消除。
 */
public class SanitizerHandler {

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
     * PreparedStatement primitive setter 出口回调
     * 覆盖 setInt/setLong/setFloat/setDouble/setShort/setByte/setBoolean/setBigDecimal/setDate/setTimestamp
     * primitive/wrapper 类型参数通过参数化查询传递，天然安全，移除参数位置的残留污点
     * @param pstmt PreparedStatement 实例
     * @param value 设置的参数值（primitive 已由 Transformer 装箱为 Object）
     */
    public static void onSetPrimitiveExit(Object pstmt, Object value) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(value, "PreparedStatement.setPrimitive");
    }

    /**
     * PreparedStatement.setObject(int, Object) 出口回调
     * @param pstmt PreparedStatement 实例
     * @param value 设置的 Object 参数值（可能带污点）
     */
    public static void onSetObjectExit(Object pstmt, Object value) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(value, "PreparedStatement.setObject");
    }

    /**
     * ESAPI Encoder.encodeForSQL 出口回调
     * @param returnValue 编码后的字符串
     * @param encoder Encoder 实例
     * @param input 原始输入字符串
     */
    public static void onEncodeForSQLExit(Object returnValue, Object encoder, Object input) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "ESAPI.encodeForSQL");
        // 编码后的值也标记为安全（如果它本身被标记为污点）
        if (returnValue != null) {
            sanitize(returnValue, "ESAPI.encodeForSQL(output)");
        }
    }

    /**
     * ESAPI Encoder.encodeForHTML 出口回调
     */
    public static void onEncodeForHTMLExit(Object returnValue, Object encoder, Object input) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "ESAPI.encodeForHTML");
        if (returnValue != null) {
            sanitize(returnValue, "ESAPI.encodeForHTML(output)");
        }
    }

    /**
     * ESAPI Encoder.encodeForJavaScript 出口回调
     */
    public static void onEncodeForJavaScriptExit(Object returnValue, Object encoder, Object input) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "ESAPI.encodeForJavaScript");
        if (returnValue != null) {
            sanitize(returnValue, "ESAPI.encodeForJavaScript(output)");
        }
    }

    /**
     * ESAPI Encoder.encodeForOS 出口回调
     * encodeForOS(Codec, String) → String，用于安全编码操作系统命令参数（CMDI 净化）
     * 复用 onHtmlEscapeExit 的净化逻辑：清除 returnValue 的污点标记
     *
     * @param returnValue 编码后的安全字符串
     * @param encoder    Encoder 实例
     * @param input      第 1 个方法参数（Codec 实例，非污点来源）
     */
    public static void onEncodeForOSExit(Object returnValue, Object encoder, Object input) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "ESAPI.encodeForOS");
        if (returnValue != null) {
            sanitize(returnValue, "ESAPI.encodeForOS(output)");
        }
    }

    /**
     * URLEncoder.encode(String, String) 出口回调
     * URL 编码是常见的输出净化手段，编码后的字符串不再具有注入语义
     * @param returnValue 编码后的字符串
     * @param input 原始输入字符串（静态方法第 1 参数）
     * @param enc 编码字符集（静态方法第 2 参数）
     */
    public static void onUrlEncodeExit(Object returnValue, Object input, Object enc) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "URLEncoder.encode");
        if (returnValue != null) {
            sanitize(returnValue, "URLEncoder.encode(output)");
        }
    }

    /**
     * Spring HtmlUtils.htmlEscape(String) 出口回调
     * HTML 转义是 XSS 净化手段，转义后的字符串不再具有注入语义
     * @param returnValue 转义后的字符串
     * @param input 原始输入字符串（静态方法第 1 参数）
     */
    public static void onHtmlEscapeExit(Object returnValue, Object input) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        sanitize(input, "HtmlUtils.htmlEscape");
        if (returnValue != null) {
            sanitize(returnValue, "HtmlUtils.htmlEscape(output)");
        }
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
