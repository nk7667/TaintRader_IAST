package com.iast.demo.handler;

import com.iast.demo.core.CallChain;
import com.iast.demo.core.IastLogger;
import com.iast.demo.core.TaintContext;

/**
 * Source Handler —— 污点源标记回调
 */
public class SourceHandler {

    public static void onGetParameterExit(Object returnValue, Object requestObj, String paramName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getParameter", paramName, returnValue, requestObj);
            markSource(returnValue, requestObj, "getParameter", paramName);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetHeaderExit(Object returnValue, Object requestObj, String headerName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getHeader", headerName, returnValue, requestObj);
            markSource(returnValue, requestObj, "getHeader", headerName);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetHeadersExit(Object returnValue, Object requestObj, String headerName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getHeaders", headerName, returnValue, requestObj);
            // 标记 Enumeration 对象本身为污点（不遍历 nextElement 以避免消耗元素）
            TaintContext.addTaint(returnValue, buildSource("getHeaders", headerName));
            addCallChain(returnValue, requestObj, "getHeaders", headerName);
            // 通过 requestObj 反射调用 getHeader(headerName) 获取值并标记值级污点
            // 这避免了消耗 Enumeration 的 nextElement 游标
            if (requestObj != null && headerName != null) {
                try {
                    java.lang.reflect.Method getHeaderMethod = requestObj.getClass().getMethod("getHeader", String.class);
                    Object headerValue = getHeaderMethod.invoke(requestObj, headerName);
                    if (headerValue instanceof String) {
                        addStringSource((String) headerValue, requestObj, "getHeaders", headerName);
                    }
                } catch (Exception ignored) {}
            }
            IastLogger.info("[IAST] Source标记污点: getHeaders(" + headerName + ") → Enumeration + 值级污点");
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetParameterMapExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getParameterMap", null, returnValue, requestObj);
            TaintContext.addTaint(returnValue, buildSource("getParameterMap", null));
            // 遍历 Map 中所有 String[] 值，标记每个 String 元素为值级污点
            if (returnValue instanceof java.util.Map) {
                java.util.Map<?, ?> map = (java.util.Map<?, ?>) returnValue;
                for (java.util.Map.Entry<?, ?> entry : map.entrySet()) {
                    Object val = entry.getValue();
                    if (val instanceof String[]) {
                        for (String s : (String[]) val) {
                            if (s != null) addStringSource(s, requestObj, "getParameterMap", entry.getKey() != null ? entry.getKey().toString() : null);
                        }
                    }
                }
            }
            addCallChain(returnValue, requestObj, "getParameterMap", null);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetParameterNamesExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getParameterNames", null, returnValue, requestObj);
            TaintContext.addTaint(returnValue, buildSource("getParameterNames", null));
            addCallChain(returnValue, requestObj, "getParameterNames", null);
            IastLogger.info("[IAST] Source标记污点: getParameterNames() → Enumeration");
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    /**
     * getHeaderNames() EXIT 回调 —— 标记返回的 Enumeration 对象为污点。
     *
     * BenchmarkTest00219/00222 等用例将 header 名字（非 header 值）作为污点参数：
     *   names = request.getHeaderNames();
     *   while (names.hasMoreElements()) { param = names.nextElement(); ... }
     *
     * 标记策略：仅标记 Enumeration 对象为对象级污点（taintMap），
     * 不遍历 nextElement 以避免消耗游标。后续 nextElement Propagator
     * (onEnumerationNextExit) 会自动把污点传播到每个 header 名字字符串。
     */
    public static void onGetHeaderNamesExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getHeaderNames", null, returnValue, requestObj);
            TaintContext.addTaint(returnValue, buildSource("getHeaderNames", null));
            addCallChain(returnValue, requestObj, "getHeaderNames", null);
            IastLogger.info("[IAST] Source标记污点: getHeaderNames() → Enumeration");
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetParameterValuesExit(Object returnValue, Object requestObj, String paramName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getParameterValues", paramName, returnValue, requestObj);
            TaintContext.addTaint(returnValue, buildSource("getParameterValues", paramName));
            if (returnValue instanceof String[]) {
                for (String s : (String[]) returnValue) {
                    if (s != null) addStringSource(s, requestObj, "getParameterValues", paramName);
                }
            }
            // 将参数名也标记为值级污点，支持 getParameterNames 循环模式
            if (paramName != null) {
                addStringSource(paramName, requestObj, "getParameterValues(paramName)", paramName);
            }
            addCallChain(returnValue, requestObj, "getParameterValues", paramName);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetQueryStringExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getQueryString", null, returnValue, requestObj);
            markSource(returnValue, requestObj, "getQueryString", null);

            // 解析查询字符串中的每个参数值并单独标记为污点
            // 解决无 @RequestParam 注解的参数不触发 resolveName 的问题
            if (returnValue instanceof String) {
                String queryString = (String) returnValue;
                if (queryString != null && queryString.length() > 0) {
                    String[] pairs = queryString.split("&");
                    for (String pair : pairs) {
                        int eqIdx = pair.indexOf('=');
                        if (eqIdx > 0 && eqIdx < pair.length() - 1) {
                            String pName = pair.substring(0, eqIdx);
                            String paramValue;
                            try {
                                paramValue = java.net.URLDecoder.decode(pair.substring(eqIdx + 1), "UTF-8");
                            } catch (Exception e) {
                                paramValue = pair.substring(eqIdx + 1);
                            }
                            if (paramValue.length() > 0) {
                                addStringSource(paramValue, requestObj, "getQueryString", pName);
                            }
                        }
                    }
                }
            }
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onResolveNameExit(Object returnValue, Object resolverObj, String paramName) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("resolveName", paramName, returnValue, resolverObj);
            markSource(returnValue, resolverObj, "resolveName", paramName);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetInputStreamExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getInputStream", null, returnValue, requestObj);
            markSource(returnValue, requestObj, "getInputStream", null);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetReaderExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getReader", null, returnValue, requestObj);
            markSource(returnValue, requestObj, "getReader", null);
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    public static void onGetCookiesExit(Object returnValue, Object requestObj) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || returnValue == null) return;
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            debugEntry("getCookies", null, returnValue, requestObj);
            if (returnValue instanceof Object[]) {
                Object[] cookies = (Object[]) returnValue;
                for (Object cookie : cookies) {
                    if (cookie == null) continue;
                    TaintContext.addTaint(cookie, buildSource("getCookies", null));
                    try {
                        java.lang.reflect.Method getName = cookie.getClass().getMethod("getName");
                        java.lang.reflect.Method getValue = cookie.getClass().getMethod("getValue");
                        Object nameObj = getName.invoke(cookie);
                        Object valueObj = getValue.invoke(cookie);
                        String cookieName = nameObj == null ? null : nameObj.toString();
                        if (valueObj instanceof String) {
                            addStringSource((String) valueObj, requestObj, "getCookies", cookieName);
                        }
                    } catch (Exception ignored) {
                    }
                }
                TaintContext.addTaint(returnValue, buildSource("getCookies", null));
                addCallChain(returnValue, requestObj, "getCookies", null);
            }
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    private static void markSource(Object returnValue, Object ownerObj, String methodName, String paramName) {
        if (returnValue == null) {
            // inHandler 保护，防止日志字符串拼接触发 Propagator
            boolean wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                IastLogger.debug("[IAST] Source返回null: " + methodName + "(" + paramName + ")");
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
            return;
        }

        if (returnValue instanceof String) {
            addStringSource((String) returnValue, ownerObj, methodName, paramName);
            return;
        }

        if (returnValue instanceof String[]) {
            String[] values = (String[]) returnValue;
            boolean wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                IastLogger.debug("[IAST] Source返回String[]: " + methodName + "(" + paramName + "), size=" + values.length);
                // addStringSource 内部已有 inHandler 保护，但 buildSource 在此上下文中也需要
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
            for (String value : values) {
                addStringSource(value, ownerObj, methodName, paramName);
            }
            // inHandler 保护 buildSource 和 IastLogger
            wasInHandler = TaintContext.isInHandler();
            TaintContext.setInHandler(true);
            try {
                TaintContext.addTaint(returnValue, buildSource(methodName, paramName));
            } finally {
                TaintContext.setInHandler(wasInHandler);
            }
            return;
        }

        // 非String/非String[] 类型（如 Enumeration, Map 等）
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            TaintContext.addTaint(returnValue, buildSource(methodName, paramName));
            addCallChain(returnValue, ownerObj, methodName, paramName);
            IastLogger.info("[IAST] Source标记污点: " + buildSource(methodName, paramName)
                    + " → type=" + returnValue.getClass().getName());
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    private static void addStringSource(String value, Object ownerObj, String methodName, String paramName) {
        if (value == null) return;
        // 在 Source 标记全程设置 inHandler=true，防止：
        // 1. buildSource() 字符串拼接触发 StringBuilder.append 误传播
        // 2. IastLogger.info() 字符串拼接中包含污点值导致误传播
        boolean wasInHandler = TaintContext.isInHandler();
        TaintContext.setInHandler(true);
        try {
            String source = buildSource(methodName, paramName);
            // 参数名标记：当 methodName 包含 "paramName" 时，说明 value 是参数名而非参数值。
            // 参数名只标记值级污点（taintStringMap），不标记对象级污点（taintMap），
            // 防止参数名字符串（如 "BenchmarkTest00570"）通过对象引用传播导致 FP：
            // 例如 StringBuilder.append(paramName) 把整个 StringBuilder 标为污点，
            // 后续 toString → substring → File.<init> → File.getPath 传播到 cmd 路径。
            boolean isParamName = methodName != null && methodName.contains("paramName");
            if (isParamName) {
                TaintContext.addTaintValueOnly(value, source);
            } else {
                TaintContext.addTaint(value, source);
            }
            addCallChain(value, ownerObj, methodName, paramName);
            IastLogger.info("[IAST] Source标记污点: " + source + " → \"" + truncate(value, 40) + "\""
                    + (isParamName ? " (值级)" : ""));
        } finally {
            TaintContext.setInHandler(wasInHandler);
        }
    }

    private static void debugEntry(String methodName, String paramName, Object returnValue, Object ownerObj) {
        if (!IastLogger.isDebugEnabled()) return;
        String ownerType = ownerObj == null ? "null" : ownerObj.getClass().getName();
        String returnType = returnValue == null ? "null" : returnValue.getClass().getName();
        String returnPreview;
        if (returnValue instanceof String) {
            returnPreview = "\"" + truncate((String) returnValue, 60) + "\"";
        } else if (returnValue instanceof String[]) {
            String[] values = (String[]) returnValue;
            returnPreview = "String[" + values.length + "]";
        } else {
            returnPreview = returnValue == null ? "null" : truncate(String.valueOf(returnValue), 60);
        }
        IastLogger.debug("[IAST] Source进入: method=" + methodName
                + ", param=" + paramName
                + ", owner=" + ownerType
                + ", returnType=" + returnType
                + ", returnValue=" + returnPreview
                + ", inRequest=" + TaintContext.isInRequest());
    }

    private static String buildSource(String methodName, String paramName) {
        if ("resolveName".equals(methodName)) {
            return "resolveName(" + paramName + ")";
        }
        if ("getHeader".equals(methodName)) {
            return "getHeader(" + paramName + ")";
        }
        if ("getHeaders".equals(methodName)) {
            return "getHeaders(" + paramName + ")";
        }
        if ("getHeaderNames".equals(methodName)) {
            return "getHeaderNames()";
        }
        if ("getQueryString".equals(methodName)) {
            return "getQueryString()";
        }
        if ("getInputStream".equals(methodName)) {
            return "getInputStream()";
        }
        if ("getReader".equals(methodName)) {
            return "getReader()";
        }
        if ("getCookies".equals(methodName)) {
            return paramName == null ? "getCookies()" : "getCookies(" + paramName + ")";
        }
        if ("getParameterValues".equals(methodName)) {
            return "getParameterValues(" + paramName + ")";
        }
        if ("getParameterMap".equals(methodName)) {
            return "getParameterMap()";
        }
        return "getParameter(" + paramName + ")";
    }

    private static void addCallChain(Object returnValue, Object ownerObj, String methodName, String paramName) {
        CallChain chain = new CallChain();
        chain.setEventType("leaveSource");
        chain.setClassName(ownerObj == null ? "unknown" : ownerObj.getClass().getName());
        chain.setMethodName(methodName);
        chain.setArgumentArray(new Object[]{paramName});
        chain.setReturnObject(returnValue);
        TaintContext.addCallChain(chain);
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
