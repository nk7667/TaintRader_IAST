package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;
import com.iast.demo.core.TaintTag;
import com.iast.demo.core.VulnReportCollector;
import com.iast.demo.core.VulnerabilityReport;

import java.util.List;
import java.util.Map;

/**
 * Sink Handler —— 污点汇聚检测回调
 *
 * 检测策略：
 * 1. 优先：对象级污点检查
 * 2. 回退：值级污点检查（字符串精确匹配）
 * 3. 再回退：子串级污点检查（解决 StringBuilder.toString 无法 Hook 的问题）
 */
public class SinkHandler {

    public static void onExecEnter(Object cmd) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(cmd, "Runtime.exec", "CommandInjection");
    }

    public static void onProcessBuilderStartEnter(Object processBuilder) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || processBuilder == null) return;

        try {
            java.lang.reflect.Method method = processBuilder.getClass().getMethod("command");
            Object result = method.invoke(processBuilder);
            if (result instanceof List) {
                List<?> commandList = (List<?>) result;

                // 优先：对象级污点检查
                for (Object arg : commandList) {
                    if (TaintContext.isTainted(arg)) {
                        checkAndReport(arg, "ProcessBuilder.start", "CommandInjection");
                        return;
                    }
                }

                // 回退：子串级污点检查
                for (Object arg : commandList) {
                    if (arg instanceof String) {
                        TaintTag tag = findSubstringTaint((String) arg);
                        if (tag != null) {
                            createReport("CommandInjection", tag, (String) arg, "ProcessBuilder.start");
                            return;
                        }
                    }
                }

                // 拼接后整体子串检查
                String joined = joinCommand(commandList);
                TaintTag tag = findSubstringTaint(joined);
                if (tag != null) {
                    createReport("CommandInjection", tag, joined, "ProcessBuilder.start");
                    return;
                }

                // 最终：安全报告
                System.out.println("[IAST] ✅ 命令执行安全（非污点数据）: " + truncate(joined, 80));
            }
        } catch (Exception e) {
            System.out.println("[IAST] ProcessBuilder.start 检测异常: " + e.getMessage());
        }
    }

    // ========================= SQL 注入 Sink =========================

    public static void onStatementExecuteEnter(Object stmt, Object sql) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkSqlInjection(stmt, sql, "Statement.execute");
    }

    public static void onStatementExecuteQueryEnter(Object stmt, Object sql) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkSqlInjection(stmt, sql, "Statement.executeQuery");
    }

    public static void onStatementExecuteUpdateEnter(Object stmt, Object sql) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkSqlInjection(stmt, sql, "Statement.executeUpdate");
    }

    /**
     * SQL 注入检测：检查 sql 参数是否为污点
     */
    private static void checkSqlInjection(Object stmt, Object sql, String sinkMethod) {
        if (sql == null) return;
        checkAndReport(sql, sinkMethod, "SqlInjection");
    }

    /**
     * 统一的污点检查 + 报告方法
     */
    private static void checkAndReport(Object cmd, String sinkMethod, String vulnType) {
        if (TaintContext.isTainted(cmd)) {
            TaintTag tag = TaintContext.getTaintTag(cmd);
            createReport(vulnType, tag, cmd instanceof String ? (String) cmd : cmd.toString(), sinkMethod);
        } else {
            // 回退：子串级检查
            String cmdStr = cmd instanceof String ? (String) cmd : cmd.toString();
            TaintTag tag = findSubstringTaint(cmdStr);
            if (tag != null) {
                createReport(vulnType, tag, cmdStr, sinkMethod);
            } else {
                System.out.println("[IAST] ✅ 安全（非污点数据）: " + truncate(cmdStr, 80));
            }
        }
    }

    /**
     * 创建结构化漏洞报告并加入收集器
     */
    private static void createReport(String vulnType, TaintTag tag, String taintedData, String sinkMethod) {
        VulnerabilityReport report = new VulnerabilityReport(
                vulnType,
                tag.getSource(),
                tag.getPropagationPath(),
                sinkMethod,
                taintedData
        );

        // 尝试获取请求 URL
        Object req = TaintContext.getHttpRequest();
        if (req != null) {
            try {
                java.lang.reflect.Method getMethod = req.getClass().getMethod("getMethod");
                java.lang.reflect.Method getRequestURI = req.getClass().getMethod("getRequestURI");
                String method = (String) getMethod.invoke(req);
                String uri = (String) getRequestURI.invoke(req);
                report.setRequestUrl(method + " " + uri);
            } catch (Exception e) {
                // 无法获取 URL，忽略
            }
        }

        VulnReportCollector.addReport(report);
    }

    /**
     * 子串级污点查找：检查目标字符串是否包含某个已标污的值
     */
    private static TaintTag findSubstringTaint(String target) {
        if (target == null) return null;
        Map<String, TaintTag> valueMap = TaintContext.getTaintStringMap();
        for (Map.Entry<String, TaintTag> entry : valueMap.entrySet()) {
            String taintedValue = entry.getKey();
            if (taintedValue != null && target.contains(taintedValue)) {
                return entry.getValue();
            }
        }
        return null;
    }

    // ========================= SSRF Sink =========================

    public static void onHttpUrlConnectEnter(Object connection) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || connection == null) return;

        try {
            java.lang.reflect.Method getURLMethod = connection.getClass().getMethod("getURL");
            Object url = getURLMethod.invoke(connection);
            String urlStr = url.toString();
            checkAndReport(urlStr, "HttpURLConnection.connect", "SSRF");
        } catch (Exception e) {
            try {
                String connStr = connection.toString();
                TaintTag tag = findSubstringTaint(connStr);
                if (tag != null) {
                    createReport("SSRF", tag, connStr, "HttpURLConnection.connect");
                }
            } catch (Exception ignored) {}
        }
    }

    // ========================= Path Traversal Sink =========================

    public static void onFileInputStreamCtorEnter(Object fis, Object path) {
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || path == null) return;
        String pathStr = (path instanceof String) ? (String) path : path.toString();
        checkAndReport(pathStr, "FileInputStream.<init>", "PathTraversal");
    }

    // ========================= 工具方法 =========================

    private static String joinCommand(List<?> commandList) {
        String result = "";
        for (int i = 0; i < commandList.size(); i++) {
            if (i > 0) result = result + " ";
            Object arg = commandList.get(i);
            if (arg != null) result = result + arg.toString();
        }
        return result;
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "null";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}
