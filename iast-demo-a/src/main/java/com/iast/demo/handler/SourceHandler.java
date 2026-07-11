package com.iast.demo.handler;

import com.iast.demo.core.CallChain;
import com.iast.demo.core.TaintContext;

/**
 * Source Handler —— 污点源标记回调
 */
public class SourceHandler {

    public static void onGetParameterExit(Object returnValue, Object requestObj, String paramName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        markSource(returnValue, requestObj, "getParameter", paramName);
    }

    public static void onGetHeaderExit(Object returnValue, Object requestObj, String headerName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        markSource(returnValue, requestObj, "getHeader", headerName);
    }

    public static void onResolveNameExit(Object returnValue, Object resolverObj, String paramName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        markSource(returnValue, resolverObj, "resolveName", paramName);
    }

    private static void markSource(Object returnValue, Object ownerObj, String methodName, String paramName) {
        if (returnValue == null) return;

        String source;
        if ("getHeader".equals(methodName)) {
            source = "getHeader(" + paramName + ")";
        } else if ("resolveName".equals(methodName)) {
            source = "resolveName(" + paramName + ")";
        } else {
            source = "getParameter(" + paramName + ")";
        }

        TaintContext.addTaint(returnValue, source);

        CallChain chain = new CallChain();
        chain.setEventType("leaveSource");
        chain.setClassName(ownerObj == null ? "unknown" : ownerObj.getClass().getName());
        chain.setMethodName(methodName);
        chain.setArgumentArray(new Object[]{paramName});
        chain.setReturnObject(returnValue);
        TaintContext.addCallChain(chain);

        System.out.println("[IAST] ★ Source标记污点: " + source
                + " → \"" + truncate(returnValue.toString(), 40) + "\"");
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
