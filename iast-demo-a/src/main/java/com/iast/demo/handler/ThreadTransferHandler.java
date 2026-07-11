package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;

/**
 * 跨线程污点传递 Handler —— Thread.start() 入口回调
 *
 * 当父线程（在 HTTP 请求上下文中）调用 Thread.start() 时，
 * 把当前污点数据存入中转站，等子线程首次 Handler 调用时取回。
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
}