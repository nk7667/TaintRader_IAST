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
        if (isInRequest() && obj != null) {
            TaintTag tag = new TaintTag(source);
            taintMap.get().put(obj, tag);
            if (obj instanceof String) {
                taintStringMap.get().put((String) obj, tag);
            }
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
            taintMap.get().put(target, newTag);
            if (target instanceof String) {
                taintStringMap.get().put((String) target, newTag);
            }
        }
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
