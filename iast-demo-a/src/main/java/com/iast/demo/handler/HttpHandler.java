package com.iast.demo.handler;

import com.iast.demo.core.CallChain;
import com.iast.demo.core.TaintContext;
import com.iast.demo.core.VulnReportCollector;

import java.util.LinkedList;

/**
 * Http Handler —— HTTP 请求边界回调
 */
public class HttpHandler {

    public static void onServiceEnter(Object req, Object resp) {
        TaintContext.enterRequest(req, resp);

        CallChain chain = new CallChain();
        chain.setEventType("enterHttp");
        chain.setClassName(req == null ? "unknown" : req.getClass().getName());
        chain.setMethodName("service");
        TaintContext.addCallChain(chain);

        System.out.println("[IAST] → HTTP请求进入");
    }

    public static void onServiceExit() {
        CallChain chain = new CallChain();
        chain.setEventType("leaveHttp");
        TaintContext.addCallChain(chain);

        LinkedList<CallChain> snapshot = new LinkedList<CallChain>(TaintContext.getCallChain());
        System.out.println("[IAST] ← HTTP请求结束 (污点数: " + TaintContext.getTaintCount() + ")");
        for (CallChain cc : snapshot) {
            System.out.println("[IAST]   " + cc);
        }

        TaintContext.leaveRequest();
        VulnReportCollector.clear();
    }
}
