package com.iast.demo.core;

import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedList;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 污点上下文 + 请求上下文 —— IAST 的核心数据模型
 *
 * 两个数据结构并存：
 * 1. IdentityHashMap（O(1) 污点检测）—— 来自 A1
 * 2. LinkedList<CallChain>（完整事件序列）—— A3 新增
 *
 * B5 新增：跨线程污点传递
 * - ConcurrentHashMap<Thread, TaintTransfer> 作为中转站
 * - Thread.start() 时父线程把污点数据存入中转站
 * - 子线程首次 Handler 调用时从中转站取回
 */
public class TaintContext {

    /** 当前请求的污点映射表：Object → TaintTag */
    private static final ThreadLocal<IdentityHashMap<Object, TaintTag>> taintMap =
            new ThreadLocal<IdentityHashMap<Object, TaintTag>>() {
                @Override
                protected IdentityHashMap<Object, TaintTag> initialValue() {
                    return new IdentityHashMap<Object, TaintTag>();
                }
            };

    /** 当前请求的值级污点映射表：String 值 → TaintTag */
    private static final ThreadLocal<HashMap<String, TaintTag>> taintStringMap =
            new ThreadLocal<HashMap<String, TaintTag>>() {
                @Override
                protected HashMap<String, TaintTag> initialValue() {
                    return new HashMap<String, TaintTag>();
                }
            };

    /** 防递归守卫 */
    private static final ThreadLocal<Boolean> inHandler =
            new ThreadLocal<Boolean>() {
                @Override
                protected Boolean initialValue() {
                    return Boolean.FALSE;
                }
            };

    /** 当前是否在 HTTP 请求上下文中 */
    private static final ThreadLocal<Boolean> inRequest =
            new ThreadLocal<Boolean>() {
                @Override
                protected Boolean initialValue() {
                    return Boolean.FALSE;
                }
            };

    /** 当前请求的调用链记录 */
    private static final ThreadLocal<LinkedList<CallChain>> callChain =
            new ThreadLocal<LinkedList<CallChain>>() {
                @Override
                protected LinkedList<CallChain> initialValue() {
                    return new LinkedList<CallChain>();
                }
            };

    /** 当前请求的 request 对象 */
    private static final ThreadLocal<Object> httpRequest =
            new ThreadLocal<Object>();

    /** 当前请求的 response 对象 */
    private static final ThreadLocal<Object> httpResponse =
            new ThreadLocal<Object>();

    // ==================== 跨线程污点传递 ====================

    /**
     * 跨线程污点中转站
     * key = 子线程对象, value = 父线程要传递的污点数据
     */
    private static final ConcurrentHashMap<Thread, TaintTransfer> transferStation =
            new ConcurrentHashMap<Thread, TaintTransfer>();

    /**
     * 跨线程传递数据包
     * 只传递值级污点（String → TaintTag），不传对象级（Object 引用跨线程无意义）
     */
    public static class TaintTransfer {
        public final HashMap<String, TaintTag> stringTaints;
        public final Object httpRequest;
        public final Object httpResponse;

        public TaintTransfer(HashMap<String, TaintTag> stringTaints,
                              Object httpRequest, Object httpResponse) {
            this.stringTaints = new HashMap<String, TaintTag>(stringTaints);
            this.httpRequest = httpRequest;
            this.httpResponse = httpResponse;
        }
    }

    /** Thread.start() 时调用：把当前线程的污点数据存入中转站 */
    public static void transferToChildThread(Thread childThread) {
        if (!isInRequest()) return;
        HashMap<String, TaintTag> stringTaints = taintStringMap.get();
        if (stringTaints.isEmpty()) return;

        TaintTransfer transfer = new TaintTransfer(
                stringTaints, httpRequest.get(), httpResponse.get());
        transferStation.put(childThread, transfer);
        System.out.println("[IAST] 🔄 跨线程污点传递: 父线程→" + childThread.getName()
                + ", 传递 " + stringTaints.size() + " 个值级污点");
    }

    /** 子线程首次 Handler 调用时调用：从中转站取回父线程的污点数据 */
    public static void receiveFromParentThread() {
        Thread current = Thread.currentThread();
        TaintTransfer transfer = transferStation.remove(current);
        if (transfer == null) return;

        // 恢复值级污点
        taintStringMap.get().putAll(transfer.stringTaints);
        // 标记为在请求中
        inRequest.set(true);
        // 恢复 HTTP 请求对象
        httpRequest.set(transfer.httpRequest);
        httpResponse.set(transfer.httpResponse);

        System.out.println("[IAST] 🔄 子线程接收污点: " + current.getName()
                + ", 接收 " + transfer.stringTaints.size() + " 个值级污点");
    }

    /** TaintRunnableWrapper.run() 中调用：从传递数据包恢复污点上下文 */
    public static void restoreFromTransfer(TaintTransfer transfer) {
        if (transfer == null) return;
        taintStringMap.get().putAll(transfer.stringTaints);
        inRequest.set(true);
        httpRequest.set(transfer.httpRequest);
        httpResponse.set(transfer.httpResponse);
        System.out.println("[IAST] 🔄 线程池恢复污点: " + Thread.currentThread().getName()
                + ", 恢复 " + transfer.stringTaints.size() + " 个值级污点");
    }

    /** 清理中转站中已结束线程的残留数据 */
    public static void cleanupTransferStation() {
        for (Thread t : transferStation.keySet()) {
            if (!t.isAlive()) {
                transferStation.remove(t);
            }
        }
    }

    // ==================== Handler 工具 ====================

    public static boolean isInHandler() {
        return inHandler.get();
    }

    public static void setInHandler(boolean value) {
        inHandler.set(value);
    }

    // ==================== HTTP 请求边界 ====================

    /**
     * Http 插桩点调用 —— 标记请求开始
     * 存储原始 Request/Response 对象，供后续 Handler 使用
     */
    public static void enterRequest(Object req, Object resp) {
        taintMap.get().clear();
        taintStringMap.get().clear();
        callChain.get().clear();
        inRequest.set(true);
        httpRequest.set(req);
        httpResponse.set(resp);
    }

    /** Http 插桩点调用 —— 标记请求结束，清理所有状态 */
    public static void leaveRequest() {
        taintMap.get().clear();
        taintStringMap.get().clear();
        callChain.get().clear();
        inRequest.set(false);
        httpRequest.remove();
        httpResponse.remove();
    }

    public static boolean isInRequest() {
        return inRequest.get();
    }

    public static Object getHttpRequest() {
        return httpRequest.get();
    }

    public static Object getHttpResponse() {
        return httpResponse.get();
    }

    // ==================== CallChain：调用链记录 ====================

    /** 添加一个调用链事件 */
    public static void addCallChain(CallChain chain) {
        if (isInRequest()) {
            callChain.get().add(chain);
        }
    }

    /** 获取完整调用链 */
    public static LinkedList<CallChain> getCallChain() {
        return isInRequest() ? callChain.get() : new LinkedList<>();
    }

    // ==================== Source：污点源标记 ====================

    public static void addTaint(Object obj, String source) {
        if (!isInRequest() || obj == null) return;
        // 在 Source 标记期间设置 inHandler=true，防止 buildSource() 中的字符串拼接
        // 触发 StringBuilder.append Propagator 回调误传播污点到 source 描述字符串。
        // 例如 "getParameterValues(" + paramName + ")" 中的 append(paramName)
        // 如果 paramName 已在 taintStringMap 中，会误把 source 描述字符串标记为污点。
        boolean wasInHandler = inHandler.get();
        inHandler.set(true);
        try {
            TaintTag tag = new TaintTag(source);
            taintMap.get().put(obj, tag);
            if (obj instanceof String) {
                String str = (String) obj;
                // 空字符串不加入值级污点映射：空串在 JVM 中广泛出现，
                // 值级匹配会导致 StringBuilder.append("") 等内部操作误传播污点，
                // 造成 insecureCmd.bat 路径等非用户控制数据被误标。
                // 对象级追踪（IdentityHashMap）仍然有效，同一空串对象可被检测。
                if (!str.isEmpty()) {
                    taintStringMap.get().put(str, tag);
                }
            }
        } finally {
            inHandler.set(wasInHandler);
        }
    }

    /**
     * 只标记值级污点（taintStringMap），不标记对象级污点（taintMap）。
     * 用于参数名标记：参数名（如 "BenchmarkTest00570"）不应通过对象引用传播，
     * 否则 StringBuilder.append(paramName) 会把整个 StringBuilder 标为污点，
     * 导致后续 toString → substring → File.<init> → File.getPath 传播到非用户控制数据。
     * 值级匹配仍然有效，确保同一值的字符串能被检测。
     */
    public static void addTaintValueOnly(Object obj, String source) {
        if (!isInRequest() || obj == null) return;
        boolean wasInHandler = inHandler.get();
        inHandler.set(true);
        try {
            if (obj instanceof String) {
                String str = (String) obj;
                if (!str.isEmpty()) {
                    TaintTag tag = new TaintTag(source);
                    taintStringMap.get().put(str, tag);
                }
            }
        } finally {
            inHandler.set(wasInHandler);
        }
    }

    // ==================== Propagator：污点传播 ====================

    public static void propagateTaint(Object source, Object target, String propagator) {
        if (isInRequest() && source != null && target != null
                && isTainted(source) && !isTainted(target)) {
            TaintTag sourceTag = getTaintTag(source);
            TaintTag newTag = new TaintTag(sourceTag.getSource());
            String origPath = sourceTag.getPropagationPath();
            if (origPath != null && !origPath.isEmpty()) {
                for (String step : origPath.split(" → ")) {
                    newTag.appendPropagation(step);
                }
            }
            newTag.appendPropagation(propagator);
            addDerivedTaint(target, newTag);
        }
    }

    /**
     * 强制传播污点 —— 不检查 !isTainted(target)，确保 target 被加入 taintMap（对象级）。
     *
     * 用于 new String(byte[]) 等场景：当 byte[] 被标记为对象级污点后，
     * new String(byte[]) 产生的新 String 可能与原始 param 值相同（如 "testvalue"），
     * 此时 isTainted(newString) 通过 taintStringMap 值级匹配返回 true，
     * 导致 propagateTaint 跳过传播，新 String 未加入 taintMap。
     * 后续 StringBuilder.append(newString) 使用 isObjectLevelTaint 检查返回 false，
     * 传播链断裂。
     *
     * 此方法绕过 !isTainted(target) 检查，直接调用 addDerivedTaint 确保 target 加入 taintMap。
     */
    public static void forcePropagateTaint(Object source, Object target, String propagator) {
        if (isInRequest() && source != null && target != null && isTainted(source)) {
            TaintTag sourceTag = getTaintTag(source);
            if (sourceTag == null) return;
            TaintTag newTag = new TaintTag(sourceTag.getSource());
            String origPath = sourceTag.getPropagationPath();
            if (origPath != null && !origPath.isEmpty()) {
                for (String step : origPath.split(" → ")) {
                    newTag.appendPropagation(step);
                }
            }
            newTag.appendPropagation(propagator);
            addDerivedTaint(target, newTag);
        }
    }

    public static void addDerivedTaint(Object obj, TaintTag tag) {
        if (isInRequest() && obj != null && tag != null) {
            taintMap.get().put(obj, tag);
            if (obj instanceof String) {
                String str = (String) obj;
                if (!str.isEmpty() && !isSourceDescriptionString(str)) {
                    taintStringMap.get().put(str, tag);
                }
            }
        }
    }

    /**
     * 检测字符串是否为 Source 描述字符串（buildSource() 的产物）。
     * 这些字符串如 "getParameterValues(answer)" 是由字符串拼接产生的元数据，
     * 不是用户输入数据，不应加入值级污点映射 taintStringMap。
     * 否则后续任何值等于该描述的字符串都会被误判为污点，导致 FP。
     */
    private static boolean isSourceDescriptionString(String str) {
        if (str.startsWith("getParameter(")) return true;
        if (str.startsWith("getParameterValues(")) return true;
        if (str.startsWith("getParameterMap(")) return true;
        if (str.startsWith("getParameterNames(")) return true;
        if (str.startsWith("getHeader(")) return true;
        if (str.startsWith("getHeaders(")) return true;
        if (str.startsWith("getHeaderNames(")) return true;
        if (str.startsWith("getQueryString(")) return true;
        if (str.startsWith("getInputStream(")) return true;
        if (str.startsWith("getReader(")) return true;
        if (str.startsWith("getCookies(")) return true;
        if (str.startsWith("resolveName(")) return true;
        if (str.startsWith("getCookie(")) return true;
        return false;
    }

    // ==================== Sink：污点汇聚检测 ====================

    public static boolean isTainted(Object obj) {
        if (!isInRequest() || obj == null) return false;
        if (taintMap.get().containsKey(obj)) return true;
        if (obj instanceof String) {
            return taintStringMap.get().containsKey((String) obj);
        }
        return false;
    }

    /**
     * 检查对象是否为对象级污点（仅在 IdentityHashMap 中命中，不在 taintStringMap 值级匹配中命中）。
     * 用于 StringBuilder.append(arg) 等场景：如果 arg 仅值级匹配命中，
     * 说明它不是同一个污点对象引用，不应传播。
     * 这避免了 buildSource() 中字符串拼接误传播参数名污点的问题。
     */
    public static boolean isObjectLevelTaint(Object obj) {
        if (!isInRequest() || obj == null) return false;
        return taintMap.get().containsKey(obj);
    }

    public static TaintTag getTaintTag(Object obj) {
        if (isInRequest() && obj != null) {
            TaintTag tag = taintMap.get().get(obj);
            if (tag != null) return tag;
            if (obj instanceof String) {
                return taintStringMap.get().get((String) obj);
            }
        }
        return null;
    }

    // ==================== Sanitizer：污点净化 ====================

    /** 移除对象的污点标记（Sanitizer 回调使用） */
    public static void removeTaint(Object obj) {
        if (isInRequest() && obj != null) {
            taintMap.get().remove(obj);
            if (obj instanceof String) {
                taintStringMap.get().remove((String) obj);
            }
        }
    }

    // ==================== 调试工具 ====================

    public static int getTaintCount() {
        return isInRequest() ? taintMap.get().size() : 0;
    }

    /** 获取值级污点映射表（供 SinkHandler 子串检查使用） */
    public static HashMap<String, TaintTag> getTaintStringMap() {
        return isInRequest() ? taintStringMap.get() : new HashMap<String, TaintTag>();
    }
}
