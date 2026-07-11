package com.iast.demo.handler;

import com.iast.demo.core.CallChain;
import com.iast.demo.core.TaintContext;

/**
 * Propagator Handler —— 污点传播回调
 *
 * 防递归策略：所有 Handler 方法在执行期间设置 inHandler=true，
 * 避免日志打印等内部操作触发二次 toString() 回调
 */
public class PropagatorHandler {

    public static void onConcatExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean argTainted = TaintContext.isTainted(arg);

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "String.concat(this)" : "String.concat(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("String.concat", returnValue);
                System.out.println("[IAST] ★ Propagator传播污点: " + propagator
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringBuilderAppendExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean argTainted = TaintContext.isTainted(arg);

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "StringBuilder.append(this)" : "StringBuilder.append(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("StringBuilder.append", returnValue);
                System.out.println("[IAST] ★ Propagator传播污点: " + propagator
                        + " → StringBuilder@" + Integer.toHexString(System.identityHashCode(returnValue)));
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onStringBufferAppendExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            boolean thisTainted = TaintContext.isTainted(thisObj);
            boolean argTainted = TaintContext.isTainted(arg);

            if (thisTainted || argTainted) {
                Object taintSource = thisTainted ? thisObj : arg;
                String propagator = thisTainted ? "StringBuffer.append(this)" : "StringBuffer.append(arg)";
                TaintContext.propagateTaint(taintSource, returnValue, propagator);
                addCallChain("StringBuffer.append", returnValue);
                System.out.println("[IAST] ★ Propagator传播污点: " + propagator);
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    /**
     * StringBuilder/StringBuffer.toString() —— 关键传播点
     * 把 Builder 对象上的污点传播到最终的 String
     *
     * 防递归：通过 inHandler 守卫避免日志 toString() 触发二次回调
     */
    public static void onBuilderToStringExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null || thisObj == null) return;

        TaintContext.setInHandler(true);
        try {
            if (TaintContext.isTainted(thisObj)) {
                String builderType = thisObj.getClass().getSimpleName();
                TaintContext.propagateTaint(thisObj, returnValue, builderType + ".toString(this)");
                addCallChain(builderType + ".toString", returnValue);
                System.out.println("[IAST] ★ Propagator传播污点: " + builderType + ".toString(this)"
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    public static void onUrlDecodeExit(Object returnValue, Object thisObj, Object arg) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || TaintContext.isInHandler() || returnValue == null) return;

        TaintContext.setInHandler(true);
        try {
            if (TaintContext.isTainted(arg)) {
                TaintContext.propagateTaint(arg, returnValue, "URLDecoder.decode(arg)");
                addCallChain("URLDecoder.decode", returnValue);
                System.out.println("[IAST] ★ Propagator传播污点: URLDecoder.decode(arg)"
                        + " → \"" + truncate(returnValue.toString(), 50) + "\"");
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static void addCallChain(String methodName, Object returnValue) {
        CallChain chain = new CallChain();
        chain.setEventType("leavePropagator");
        chain.setMethodName(methodName);
        chain.setReturnObject(returnValue);
        TaintContext.addCallChain(chain);
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
