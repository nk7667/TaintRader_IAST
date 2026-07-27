package com.iast.demo.handler;

import com.iast.demo.core.TaintContext;
import com.iast.demo.core.TaintTag;
import com.iast.demo.core.VulnReportCollector;
import com.iast.demo.core.VulnerabilityReport;
import com.iast.demo.util.AgentEarlyLog;

import java.util.List;
import java.util.Set;
import java.util.HashSet;

import com.iast.demo.core.IastLogger;
import com.iast.demo.core.ReportUploader;

/**
 * Sink Handler —— 污点汇聚检测回调
 *
 * 检测策略：对象级污点检查（IdentityHashMap，精确匹配）
 *
 * IAST 只做检测和报告，不做阻断。阻断能力属于 RASP 项目。
 */
public class SinkHandler {

    /** 反序列化危险类黑名单（CommonsCollections 利用链核心类） */
    private static final Set<String> DESERIALIZATION_BLACKLIST = new HashSet<String>();
    static {
        // CommonsCollections 利用链
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.functors.InvokerTransformer");
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.functors.InstantiateTransformer");
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.functors.ConstantTransformer");
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.functors.ChainedTransformer");
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.map.LazyMap");
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.collections.keyvalue.TiedMapEntry");
        // CommonsBeanutils
        DESERIALIZATION_BLACKLIST.add("org.apache.commons.beanutils.BeanComparator");
        // Spring
        DESERIALIZATION_BLACKLIST.add("org.springframework.beans.factory.ObjectFactory");
        // ROME
        DESERIALIZATION_BLACKLIST.add("com.rometools.rome.feed.impl.EqualsBean");
        DESERIALIZATION_BLACKLIST.add("com.rometools.rome.feed.impl.ToStringBean");
    }

    public static void onExecEnter(Object cmd) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(cmd, "Runtime.exec", "CommandInjection");
    }

    public static void onExecArrayEnter(Object cmdArray, Object envArray) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (envArray instanceof String[]) {
            for (String env : (String[]) envArray) {
                if (env != null) {
                    checkAndReport(env, "Runtime.exec(env)", "CommandInjection");
                }
            }
        }
        if (cmdArray instanceof String[]) {
            for (String cmd : (String[]) cmdArray) {
                if (cmd != null) {
                    checkAndReport(cmd, "Runtime.exec(cmdArray)", "CommandInjection");
                }
            }
        }
    }

    public static void onExecStringEnvEnter(Object cmd, Object envArray) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        // 检查命令字符串
        if (cmd instanceof String) {
            checkAndReport(cmd, "Runtime.exec(cmd)", "CommandInjection");
        }
        // 检查环境变量数组
        if (envArray instanceof String[]) {
            for (String env : (String[]) envArray) {
                if (env != null) {
                    checkAndReport(env, "Runtime.exec(env)", "CommandInjection");
                }
            }
        }
    }

    public static void onProcessBuilderStartEnter(Object processBuilder) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || processBuilder == null) return;

        try {
            java.lang.reflect.Method method = processBuilder.getClass().getMethod("command");
            Object result = method.invoke(processBuilder);
            if (result instanceof List) {
                List<?> commandList = (List<?>) result;

                if (TaintContext.isTainted(commandList)) {
                    TaintTag tag = TaintContext.getTaintTag(commandList);
                    createReport("CommandInjection", tag, joinCommand(commandList), "ProcessBuilder.start");
                    return;
                }

                for (Object arg : commandList) {
                    if (arg != null && TaintContext.isTainted(arg)) {
                        TaintTag tag = TaintContext.getTaintTag(arg);
                        createReport("CommandInjection", tag, arg.toString(), "ProcessBuilder.start");
                        return;
                    }
                }

                String joined = joinCommand(commandList);
                IastLogger.debug("[IAST] 命令执行安全（非污点数据）: " + truncate(joined, 80));
            }
        } catch (Exception e) {
            IastLogger.warn("[IAST] ProcessBuilder.start 检测异常: " + e.getMessage());
        }
    }

    // ========================= SQL 注入 Sink =========================

    public static void onStatementExecuteEnter(Object stmt, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        System.out.println("[IAST DEBUG] JDBC hit Statement.execute");
        AgentEarlyLog.write("[IAST DEBUG] onStatementExecuteEnter: sql=" + (sql instanceof String ? truncate((String)sql, 120) : String.valueOf(sql)) + ", isTainted=" + TaintContext.isTainted(sql));
        checkSqlInjection(stmt, sql, "Statement.execute");
    }

    public static void onStatementExecuteQueryEnter(Object stmt, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        System.out.println("[IAST DEBUG] JDBC hit Statement.executeQuery");
        checkSqlInjection(stmt, sql, "Statement.executeQuery");
    }

    public static void onStatementExecuteUpdateEnter(Object stmt, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkSqlInjection(stmt, sql, "Statement.executeUpdate");
    }

    public static void onJdbcTemplateQueryEnter(Object jdbcTemplate, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(sql, "JdbcTemplate.query", "SqlInjection");
    }

    public static void onJdbcTemplateQueryForMapEnter(Object jdbcTemplate, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(sql, "JdbcTemplate.queryForMap", "SqlInjection");
    }

    public static void onJdbcTemplateQueryForObjectEnter(Object jdbcTemplate, Object sql) {
        AgentEarlyLog.write("[IAST DEBUG] onJdbcTemplateQueryForObjectEnter called, sql=" + sql + ", inRequest=" + TaintContext.isInRequest());
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        System.out.println("[IAST DEBUG] JDBC hit JdbcTemplate.queryForObject");
        checkAndReport(sql, "JdbcTemplate.queryForObject", "SqlInjection");
        AgentEarlyLog.write("[IAST DEBUG] onJdbcTemplateQueryForObjectEnter returned from checkAndReport");
    }

    public static void onJdbcTemplateQueryForRowSetEnter(Object jdbcTemplate, Object sql) {
        AgentEarlyLog.write("[IAST DEBUG] onJdbcTemplateQueryForRowSetEnter called, sql=" + sql + ", inRequest=" + TaintContext.isInRequest());
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        System.out.println("[IAST DEBUG] JDBC hit JdbcTemplate.queryForRowSet");
        checkAndReport(sql, "JdbcTemplate.queryForRowSet", "SqlInjection");
    }

    public static void onJdbcTemplateExecuteEnter(Object jdbcTemplate, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(sql, "JdbcTemplate.execute", "SqlInjection");
    }

    public static void onStatementExecuteNoArgEnter(Object stmt) {
        System.out.println("[IAST DEBUG] onStatementExecuteNoArgEnter called, stmt=" + (stmt != null ? stmt.getClass().getName() : "null") + ", inRequest=" + TaintContext.isInRequest() + ", isUploading=" + ReportUploader.isUploading());
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        System.out.println("[IAST DEBUG] onStatementExecuteNoArgEnter: stmt isTainted=" + TaintContext.isTainted(stmt));
        String sql = extractSqlFromStatement(stmt);
        if (sql != null) {
            System.out.println("[IAST DEBUG] onStatementExecuteNoArgEnter: extracted sql=" + truncate(sql, 120));
            checkAndReport(sql, "PreparedStatement.execute", "SqlInjection");
        } else {
            System.out.println("[IAST DEBUG] onStatementExecuteNoArgEnter: extractSqlFromStatement returned null, stmt isTainted=" + TaintContext.isTainted(stmt));
        }
    }

    public static void onStatementExecuteQueryNoArgEnter(Object stmt) {
        System.out.println("[IAST DEBUG] onStatementExecuteQueryNoArgEnter called, stmt=" + (stmt != null ? stmt.getClass().getName() : "null") + ", inRequest=" + TaintContext.isInRequest() + ", isUploading=" + ReportUploader.isUploading());
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        String sql = extractSqlFromStatement(stmt);
        if (sql != null) {
            System.out.println("[IAST DEBUG] JDBC hit PreparedStatement.executeQuery");
            checkAndReport(sql, "PreparedStatement.executeQuery", "SqlInjection");
        }
    }

    public static void onStatementExecuteUpdateNoArgEnter(Object stmt) {
        System.out.println("[IAST DEBUG] onStatementExecuteUpdateNoArgEnter called, stmt=" + (stmt != null ? stmt.getClass().getName() : "null") + ", inRequest=" + TaintContext.isInRequest() + ", isUploading=" + ReportUploader.isUploading());
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        String sql = extractSqlFromStatement(stmt);
        if (sql != null) {
            checkAndReport(sql, "Statement.executeUpdate", "SqlInjection");
        }
    }

    // ========================= addBatch / executeBatch Sink =========================

    /**
     * 每个 Statement 对象关联的 batch SQL 列表（仅记录污点 SQL）。
     * 使用 IdentityHashMap 以引用相等性匹配 Statement 对象；
     * synchronizedMap 保证多线程安全；executeBatch 时清理条目。
     */
    private static final java.util.Map<Object, java.util.List<String>> BATCH_SQL_MAP =
            java.util.Collections.synchronizedMap(new java.util.IdentityHashMap<Object, java.util.List<String>>());

    /**
     * Statement.addBatch(String sql) ENTER：若 sql 为污点，暂存到该 Statement 关联的列表中，
     * 等 executeBatch() 时检查并报告。
     */
    public static void onStatementAddBatchEnter(Object stmt, Object sql) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || sql == null) return;
        if (!TaintContext.isTainted(sql)) return;
        synchronized (BATCH_SQL_MAP) {
            java.util.List<String> list = BATCH_SQL_MAP.get(stmt);
            if (list == null) {
                list = new java.util.ArrayList<String>();
                BATCH_SQL_MAP.put(stmt, list);
            }
            list.add(sql instanceof String ? (String) sql : sql.toString());
        }
        AgentEarlyLog.write("[IAST DEBUG] onStatementAddBatchEnter: tainted SQL recorded for stmt=" + stmt.getClass().getName());
    }

    /**
     * Statement.executeBatch() / PreparedStatement.executeBatch() ENTER：
     * 检查累积的污点 SQL 列表，以及 Statement 对象本身的污点（PreparedStatement 场景）。
     */
    public static void onStatementExecuteBatchEnter(Object stmt) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;

        // 1. 检查 addBatch(String) 累积的污点 SQL
        java.util.List<String> batchSqls;
        synchronized (BATCH_SQL_MAP) {
            batchSqls = BATCH_SQL_MAP.remove(stmt);
        }
        if (batchSqls != null) {
            for (String sql : batchSqls) {
                checkAndReport(sql, "Statement.executeBatch", "SqlInjection");
            }
        }

        // 2. 检查 PreparedStatement 本身是否被污点（prepareStatement 传播器已标记）
        if (TaintContext.isTainted(stmt)) {
            String sql = extractSqlFromStatement(stmt);
            if (sql != null) {
                checkAndReport(sql, "PreparedStatement.executeBatch", "SqlInjection");
            }
        }
    }

    /**
     * PreparedStatement.addBatch() ENTER：无 SQL 参数，PS 本身已通过 prepareStatement 传播器标记。
     * 实际检查在 executeBatch() 时进行，此处无需操作。
     */
    public static void onPreparedStatementAddBatchEnter(Object stmt) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        // no-op: 污点 SQL 已在 prepareStatement 时绑定到 PS 对象，由 executeBatch 检查
    }

    private static String extractSqlFromStatement(Object stmt) {
        if (stmt == null) return null;
        boolean isTainted = TaintContext.isTainted(stmt);
        System.out.println("[IAST DEBUG] extractSqlFromStatement: stmt type=" + stmt.getClass().getName() + ", isTainted=" + isTainted);
        if (isTainted) {
            try {
                String sql = stmt.toString();
                // Propagate taint from the PreparedStatement to the extracted SQL string
                // so that checkAndReport can detect it via isTainted()
                TaintContext.propagateTaint(stmt, sql, "PreparedStatement.getSql");
                System.out.println("[IAST DEBUG] extractSqlFromStatement: sql extracted and taint propagated, sql=" + truncate(sql, 120));
                return sql;
            } catch (Exception e) {
                System.out.println("[IAST DEBUG] extractSqlFromStatement: exception=" + e.getMessage());
                return null;
            }
        }
        return null;
    }

    private static void checkSqlInjection(Object stmt, Object sql, String sinkMethod) {
        if (sql == null) return;
        checkAndReport(sql, sinkMethod, "SqlInjection");
    }

    private static void checkAndReport(Object cmd, String sinkMethod, String vulnType) {
        if (cmd == null || TaintContext.isInHandler()) return;
        TaintContext.setInHandler(true);
        try {
            if (TaintContext.isTainted(cmd)) {
                TaintTag tag = TaintContext.getTaintTag(cmd);
                String cmdStr = cmd instanceof String ? (String) cmd : cmd.toString();
                if ("SqlInjection".equals(vulnType)) {
                    AgentEarlyLog.write("[IAST DEBUG] checkAndReport: SqlInjection via isTainted=true, cmd=" + truncate(cmdStr, 120) + ", tag=" + (tag != null ? tag.getSource() : "null"));
                }
                createReport(vulnType, tag, cmdStr, sinkMethod);
            } else {
                String cmdStr = cmd instanceof String ? (String) cmd : cmd.toString();
                IastLogger.debug("[IAST] 安全（非污点数据）: " + truncate(cmdStr, 80));
            }
        } finally {
            TaintContext.setInHandler(false);
        }
    }

    private static void createReport(String vulnType, TaintTag tag, String taintedData, String sinkMethod) {
        VulnerabilityReport report = new VulnerabilityReport(
                vulnType,
                tag.getSource(),
                tag.getPropagationPath(),
                sinkMethod,
                taintedData
        );

        Object req = TaintContext.getHttpRequest();
        if (req != null) {
            try {
                java.lang.reflect.Method getMethod = req.getClass().getMethod("getMethod");
                java.lang.reflect.Method getRequestURI = req.getClass().getMethod("getRequestURI");
                String method = (String) getMethod.invoke(req);
                String uri = (String) getRequestURI.invoke(req);
                report.setRequestMethod(method);
                report.setRequestUrl(uri);
                report.setTestcaseId(extractBenchmarkTestcaseId(uri));
                report.setRunId(System.getProperty("iast.benchmark.run-id", ""));
            } catch (Exception e) {
            }
        }

        VulnReportCollector.addReport(report);
    }

    private static String extractBenchmarkTestcaseId(String uri) {
        if (uri == null) return "";
        java.util.regex.Matcher matcher = java.util.regex.Pattern
                .compile("BenchmarkTest\\d{5}")
                .matcher(uri);
        return matcher.find() ? matcher.group() : "";
    }

    // ========================= SSRF Sink =========================

    public static void onHttpUrlConnectEnter(Object connection) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || connection == null) return;

        try {
            java.lang.reflect.Method getURLMethod = connection.getClass().getMethod("getURL");
            Object url = getURLMethod.invoke(connection);
            String urlStr = url.toString();
            checkAndReport(urlStr, "HttpURLConnection.connect", "SSRF");
        } catch (Exception e) {
            IastLogger.debug("[IAST] HttpURLConnection 检测异常: " + e.getMessage());
        }
    }

    // ========================= Path Traversal Sink =========================

    public static void onFileInputStreamCtorEnter(Object fis, Object path) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || path == null) return;
        boolean pathTainted = TaintContext.isTainted(path);
        System.out.println("[IAST DEBUG] onFileInputStreamCtorEnter: fis=" + (fis != null ? fis.getClass().getName() : "null") + ", path=" + (path instanceof String ? truncate((String)path, 60) : path.toString()) + ", pathTainted=" + pathTainted);
        String pathStr = (path instanceof String) ? (String) path : path.toString();
        checkAndReportWithPath(path, pathStr, "FileInputStream.<init>");
    }

    public static void onFileExistsEnter(Object fileObj) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || fileObj == null) return;
        boolean fileTainted = TaintContext.isTainted(fileObj);
        System.out.println("[IAST DEBUG] onFileExistsEnter: fileObj=" + (fileObj != null ? fileObj.toString() : "null") + ", fileTainted=" + fileTainted);
        checkAndReportWithPath(fileObj, fileObj.toString(), "File.exists");
    }

    // ========================= 反序列化 Sink =========================

    public static void onReadObjectEnter(Object ois) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || ois == null) return;

        if (TaintContext.isTainted(ois)) {
            TaintTag tag = TaintContext.getTaintTag(ois);
            createReport("Deserialization", tag, ois.getClass().getName(), "ObjectInputStream.readObject");
        }
    }

    public static void onResolveClassEnter(Object ois, Object desc) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || desc == null) return;

        try {
            java.lang.reflect.Method getNameMethod = desc.getClass().getMethod("getName");
            String className = (String) getNameMethod.invoke(desc);

            if (className != null && DESERIALIZATION_BLACKLIST.contains(className)) {
                TaintTag tag = new TaintTag("resolveClass(" + className + ")");
                createReport("Deserialization", tag, className, "ObjectInputStream.resolveClass");
            }
        } catch (Exception e) {
            IastLogger.debug("[IAST] resolveClass 检测异常: " + e.getMessage());
        }
    }

    // ========================= NIO PathTraversal Sink =========================

    public static void onNioPathTraversalEnter(Object thisOrResult, Object path, String sinkMethod) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || path == null) return;
        String pathStr = path.toString();
        checkAndReportWithPath(path, pathStr, sinkMethod);
    }

    // ========================= XXE Sink =========================

    public static void onXxeParseEnter(Object parser, Object input, String sinkName) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || input == null) return;
        String inputStr = input.toString();
        if (TaintContext.isTainted(input)) {
            TaintTag tag = TaintContext.getTaintTag(input);
            createReport("XXE", tag, inputStr, sinkName);
        } else {
            IastLogger.debug("[IAST] 安全（非污点数据）: " + truncate(inputStr, 80));
        }
    }

    // ========================= SpEL Injection Sink =========================

    public static void onSpelParseEnter(Object parser, Object expression) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest() || expression == null) return;
        String exprStr = expression.toString();
        if (TaintContext.isTainted(expression)) {
            TaintTag tag = TaintContext.getTaintTag(expression);
            createReport("SpELInjection", tag, exprStr, "SpelExpressionParser.parseExpression");
        } else {
            IastLogger.debug("[IAST] 安全（非污点数据）: " + truncate(exprStr, 80));
        }
    }

    // ========================= XSS Sink =========================

    public static void onPrintWriterPrintEnter(Object writer, Object content) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (content instanceof String) {
            checkAndReport(content, "PrintWriter.print", "XSS");
        }
    }

    public static void onPrintWriterFormatEnter(Object writer, Object format) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (format instanceof String) {
            checkAndReport(format, "PrintWriter.format", "XSS");
        }
    }

    public static void onPrintWriterFormatLocaleEnter(Object writer, Object format) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (format instanceof String) {
            checkAndReport(format, "PrintWriter.format", "XSS");
        }
    }

    public static void onJspWriterPrintEnter(Object writer, Object content) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (content instanceof String) {
            checkAndReport(content, "JspWriter.print", "XSS");
        } else if (content instanceof char[]) {
            checkAndReport(content, "JspWriter.print", "XSS");
        }
    }

    public static void onPrintWriterCharArrayEnter(Object writer, Object content) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (content instanceof char[]) {
            checkAndReport(content, "PrintWriter.write(char[])", "XSS");
        }
    }

    public static void onJspWriterCharArrayEnter(Object writer, Object content) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        if (content instanceof char[]) {
            checkAndReport(content, "JspWriter.write(char[])", "XSS");
        }
    }

    // ========================= LDAP Injection Sink =========================

    public static void onLdapSearchEnter(Object ctx, Object filter) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(filter, "InitialDirContext.search", "LDAPInjection");
    }

    public static void onLdapLookupEnter(Object ctx, Object name) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(name, "Context.lookup", "LDAPInjection");
    }

    // ========================= XPath Injection Sink =========================

    public static void onXPathEvaluateEnter(Object xpath, Object expression) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        checkAndReport(expression, "XPath.evaluate", "XPathInjection");
    }

    /**
     * XPathExpression.evaluate(Object, QName) 入口回调
     * Benchmark 模式: xpath.compile(expression).evaluate(item, XPathConstants.NODESET)
     * 复用 onXPathEvaluateEnter 的检测逻辑：检测第 2 个参数 Object 的污点
     *
     * @param xpathExpr XPathExpression 实例（通过 compile(taintedExpression) 可能携带污点）
     * @param item      第 1 个方法参数 Object（XML 文档或节点）
     */
    public static void onXPathExpressionEvaluateEnter(Object xpathExpr, Object item) {
        if (ReportUploader.isUploading()) return;
        TaintContext.receiveFromParentThread();
        if (!TaintContext.isInRequest()) return;
        boolean exprTainted = TaintContext.isTainted(xpathExpr);
        boolean itemTainted = TaintContext.isTainted(item);
        System.out.println("[xpathi-debug] onXPathExpressionEvaluateEnter: xpathExpr=" + (xpathExpr != null ? xpathExpr.getClass().getName() : "null")
            + ", exprTainted=" + exprTainted
            + ", item=" + (item != null ? item.getClass().getSimpleName() : "null")
            + ", itemTainted=" + itemTainted);
        checkAndReport(xpathExpr, "XPathExpression.evaluate", "XPathInjection");
    }

    private static void checkAndReportWithPath(Object pathObj, String pathStr, String sinkMethod) {
        if (TaintContext.isTainted(pathObj)) {
            TaintTag tag = TaintContext.getTaintTag(pathObj);
            createReport("PathTraversal", tag, pathStr, sinkMethod);
        } else {
            IastLogger.debug("[IAST] 安全（非污点数据）: " + truncate(pathStr, 80));
        }
    }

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
