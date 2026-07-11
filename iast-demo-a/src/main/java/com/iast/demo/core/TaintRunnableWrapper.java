package com.iast.demo.core;

/**
 * 污点传播 Runnable 包装器 —— 线程池跨线程传播的核心
 *
 * 当 ThreadPoolExecutor.execute(Runnable) 被调用时，
 * 把 Runnable 包装成 TaintRunnableWrapper，
 * 在 run() 方法中恢复父线程的污点上下文。
 *
 * 与 Thread.start() 的传递机制不同：
 * - Thread.start()：使用 ConcurrentHashMap 中转站，子线程自动取回
 * - ThreadPoolExecutor：使用 TaintRunnableWrapper 包装模式，在 ENTER 时替换参数
 *
 * 为什么需要两种机制？
 * - Thread.start() 时我们无法替换 Runnable 参数（Thread 内部已持有引用）
 * - ThreadPoolExecutor.execute() 时我们可以在方法入口替换 Runnable 参数
 */
public class TaintRunnableWrapper implements Runnable {
    private final Runnable delegate;
    private final TaintContext.TaintTransfer transfer;

    public TaintRunnableWrapper(Runnable delegate, TaintContext.TaintTransfer transfer) {
        this.delegate = delegate;
        this.transfer = transfer;
    }

    @Override
    public void run() {
        try {
            // 恢复父线程的污点数据
            TaintContext.restoreFromTransfer(transfer);
            delegate.run();
        } finally {
            TaintContext.leaveRequest();
        }
    }
}
