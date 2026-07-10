package com.iast.demo;

import com.iast.demo.handler.HttpHandler;
import com.iast.demo.handler.PropagatorHandler;
import com.iast.demo.handler.SinkHandler;
import com.iast.demo.handler.SourceHandler;

/**
 * A 阶段最小验证入口。
 *
 * 说明：
 * 1. 这个类只用于本地回归验证，不参与真实靶场扫描。
 * 2. 真实场景仍然是 Agent 挂到外部 Web 应用上。
 * 3. 这里直接调用 Handler，验证 Source -> Propagator -> Sink 链路本身可运行。
 */
public class DemoMain {

    public static void main(String[] args) {
        System.out.println("========================================");
        System.out.println("  IAST Demo A：最小回归验证");
        System.out.println("  Source -> Propagator -> Sink");
        System.out.println("========================================");
        System.out.println();

        runSafeCase();
        System.out.println();
        runTaintedCase();
    }

    private static void runSafeCase() {
        System.out.println("--- 场景 1：非污点数据 ---");
        HttpHandler.onServiceEnter(null, null);
        try {
            String cmd = "cmd /c echo safe-hello";
            SinkHandler.onExecEnter(cmd);
        } finally {
            HttpHandler.onServiceExit();
        }
    }

    private static void runTaintedCase() {
        System.out.println("--- 场景 2：污点数据到达 Sink ---");
        HttpHandler.onServiceEnter(null, null);
        try {
            String username = "admin & whoami";
            SourceHandler.onGetParameterExit(username, DemoMain.class, "username");

            String prefix = "cmd /c echo ";
            String result = prefix.concat(username);
            PropagatorHandler.onConcatExit(result, prefix, username);

            SinkHandler.onExecEnter(result);
        } finally {
            HttpHandler.onServiceExit();
        }
    }
}
