package com.iast.demo.core;

/**
 * 污点标签 —— 记录一个对象"为什么"被标记为污点
 *
 * IAST vs RASP 的核心差异：
 * - RASP 检查参数「内容」：cmd.contains(";") → 恶意字符检测
 * - IAST 检查参数「来源」：TaintTag 记录污点从哪来、经过哪些传播 → 溯源追踪
 *
 * 一个 TaintTag 包含：
 * 1. source    —— 污点来源（如 "getParameter(username)"）
 * 2. propagationPath —— 传播路径（如 "String.concat → StringBuilder.append"）
 */
public class TaintTag {

    /** 污点来源方法（如 "getParameter(username)"） */
    private final String source;

    /** 传播路径，用 → 连接（如 "String.concat(this) → StringBuilder.append"） */
    private final StringBuilder propagationPath = new StringBuilder();

    public TaintTag(String source) {
        this.source = source;
    }

    public String getSource() {
        return source;
    }

    /** 追加传播节点 */
    public void appendPropagation(String propagator) {
        if (propagationPath.length() > 0) {
            propagationPath.append(" → ");
        }
        propagationPath.append(propagator);
    }

    /** 获取完整传播路径 */
    public String getPropagationPath() {
        return propagationPath.toString();
    }

    /** 生成人类可读的完整溯源信息 */
    @Override
    public String toString() {
        if (propagationPath.length() > 0) {
            return source + " → " + propagationPath;
        }
        return source;
    }
}
