package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;
import com.iast.demo.core.TaintRunnableWrapper;

/**
 * 跨线程污点传递 Handler —— Thread.start() / ThreadPoolExecutor.execute() 入口回调
 *
 * 两种传递机制：
 * 1. Thread.start()：使用 ConcurrentHashMap 中转站，子线程自动取回
 * 2. ThreadPoolExecutor.execute()：使用 TaintRunnableWrapper 包装模式，在 ENTER 时替换 Runnable 参数
 */
public class ThreadTransferHandler {

    /**
     * Thread.start() 入口回调
     * @param thread 正在被启动的子线程对象
     */
    public static void onThreadStartEnter(Object thread) {
        if (thread instanceof Thread) {
            TaintContext.transferToChildThread((Thread) thread);
        }
    }

    /**
     * ThreadPoolExecutor.execute(Runnable) 入口回调
     * 如果当前在请求上下文中，将 Runnable 包装为 TaintRunnableWrapper
     * @param runnable 原始 Runnable 参数
     * @return 包装后的 Runnable（如果当前在请求上下文中），否则原样返回
     */
    public static Runnable wrapIfNeeded(Runnable runnable) {
        if (!TaintContext.isInRequest()) return runnable;
        if (runnable == null) return runnable;
        // 已经包装过，避免重复包装
        if (runnable instanceof TaintRunnableWrapper) return runnable;

        // 构建传递数据包
        TaintContext.TaintTransfer transfer = new TaintContext.TaintTransfer(
                TaintContext.getTaintStringMap(),
                TaintContext.getHttpRequest(),
                TaintContext.getHttpResponse());

        System.out.println("[IAST] 🔄 ThreadPoolExecutor 包装 Runnable: " + runnable.getClass().getName()
                + ", 传递 " + transfer.stringTaints.size() + " 个值级污点");
        return new TaintRunnableWrapper(runnable, transfer);
    }
}
