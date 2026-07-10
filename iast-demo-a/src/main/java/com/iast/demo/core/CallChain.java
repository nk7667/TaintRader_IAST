package com.iast.demo.core;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 调用链记录 —— 记录每个插桩事件的完整信息
 *
 * 与 TaintTag 的区别：
 * - TaintTag 只记录"为什么被标记为污点"（来源 + 传播路径）
 * - CallChain 记录"这个方法做了什么"（类名、方法名、入参、返回值）
 *
 * CallChain 是 TaintTag 的补充，不是替代：
 * - TaintTag 用于 O(1) 快速检测（isTainted）
 * - CallChain 用于生成详细漏洞报告（完整调用序列）
 */
public class CallChain {

    /** 事件类型 */
    private String eventType;  // "enterHttp"/"leaveHttp"/"enterSource"/"leaveSource"/...

    /** 类名 */
    private String className;

    /** 方法名 */
    private String methodName;

    /** 方法描述符 */
    private String methodDesc;

    /** 方法入参 */
    private Object[] argumentArray;

    /** 方法返回值 */
    private Object returnObject;

    /** 是否静态方法 */
    private boolean isStatic;

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public String getClassName() { return className; }
    public void setClassName(String className) { this.className = className; }

    public String getMethodName() { return methodName; }
    public void setMethodName(String methodName) { this.methodName = methodName; }

    public String getMethodDesc() { return methodDesc; }
    public void setMethodDesc(String methodDesc) { this.methodDesc = methodDesc; }

    public Object[] getArgumentArray() { return argumentArray; }
    public void setArgumentArray(Object[] argumentArray) { this.argumentArray = argumentArray; }

    public Object getReturnObject() { return returnObject; }
    public void setReturnObject(Object returnObject) { this.returnObject = returnObject; }

    public boolean isStatic() { return isStatic; }
    public void setStatic(boolean isStatic) { this.isStatic = isStatic; }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(eventType).append(": ");
        sb.append(className).append(".").append(methodName);
        if (argumentArray != null) {
            sb.append(" args=").append(arrayToString(argumentArray));
        }
        if (returnObject != null) {
            sb.append(" ret=").append(truncate(String.valueOf(returnObject), 60));
        }
        return sb.toString();
    }

    private static String arrayToString(Object[] arr) {
        if (arr == null) return "null";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(arr[i] == null ? "null" : truncate(String.valueOf(arr[i]), 30));
        }
        sb.append("]");
        return sb.toString();
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
