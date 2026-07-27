package com.iast.demo.core;

import com.iast.demo.core.IastLogger;
import com.iast.demo.core.ReportUploader;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 漏洞报告收集器 —— 基于 ThreadLocal 实现请求级隔离 + 去重
 *
 * 去重规则：同一请求内，vulnType + source + sinkMethod 三元组相同视为重复。
 * 例如：Runtime.exec 和 ProcessBuilder.start 报同一条命令注入，只保留第一条。
 */
public class VulnReportCollector {

    private static final ThreadLocal<List<VulnerabilityReport>> reports =
            new ThreadLocal<List<VulnerabilityReport>>() {
                @Override
                protected List<VulnerabilityReport> initialValue() {
                    return new ArrayList<VulnerabilityReport>();
                }
            };

    /**
     * 添加一条漏洞报告（自动去重）
     * @return true=新增, false=重复跳过
     */
    public static boolean addReport(VulnerabilityReport report) {
        // 去重检查：vulnType + source + sinkMethod
        for (VulnerabilityReport existing : reports.get()) {
            if (sameKey(existing, report)) {
                System.out.println("[IAST] ⏭️ 去重跳过重复漏洞: " + report.getVulnType()
                        + " @ " + report.getSinkMethod());
                return false;
            }
        }
        reports.get().add(report);
        try {
            com.iast.demo.util.DebugProbe.report("C", "VulnReportCollector.java:addReport", "[DEBUG] collector addReport enter", report.getSinkMethod());
        } catch (Throwable ignored) {}
        // 打印报告时设置 inHandler，避免报告字符串（含污点值）触发 Propagator 递归传播
        TaintContext.setInHandler(true);
        try {
            System.out.println(report.toString());
        } finally {
            TaintContext.setInHandler(false);
        }
        // 远程上报
        if (ReportUploader.isEnabled()) {
            try {
                String json = reportToJson(report);
                ReportUploader.upload(json);
            } catch (Exception e) {
                IastLogger.debug("[IAST] 构造上报 JSON 失败: " + e.getMessage());
            }
        }
        try {
            com.iast.demo.util.DebugProbe.report("C", "VulnReportCollector.java:addReport", "[DEBUG] collector addReport exit", report.getSinkMethod());
        } catch (Throwable ignored) {}
        return true;
    }

    /**
     * 判断两条报告是否为同一漏洞（去重键相同）
     */
    private static boolean sameKey(VulnerabilityReport a, VulnerabilityReport b) {
        return eq(a.getVulnType(), b.getVulnType())
                && eq(a.getSource(), b.getSource())
                && eq(a.getSinkMethod(), b.getSinkMethod());
    }

    private static boolean eq(String a, String b) {
        return (a == null && b == null) || (a != null && a.equals(b));
    }

    /** 获取当前请求的所有漏洞报告 */
    public static List<VulnerabilityReport> getReports() {
        return Collections.unmodifiableList(reports.get());
    }

    /** 清空当前请求的报告列表，在 HTTP 请求结束时调用 */
    public static void clear() {
        reports.get().clear();
    }

    /** 获取当前请求的漏洞报告数量 */
    public static int getReportCount() {
        return reports.get().size();
    }

    /** 按漏洞类型过滤报告 */
    public static List<VulnerabilityReport> getReportsByType(String vulnType) {
        List<VulnerabilityReport> filtered = new ArrayList<VulnerabilityReport>();
        for (VulnerabilityReport report : reports.get()) {
            if (vulnType.equals(report.getVulnType())) {
                filtered.add(report);
            }
        }
        return filtered;
    }

    /**
     * 将 VulnerabilityReport 转换为上报 JSON
     */
    private static String reportToJson(VulnerabilityReport report) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"project_id\":").append(ReportUploader.getProjectId()).append(",");
        sb.append("\"agent_id\":").append(ReportUploader.getAgentId()).append(",");
        sb.append("\"vuln_type\":\"").append(escapeJson(report.getVulnType())).append("\",");
        sb.append("\"source\":\"").append(escapeJson(report.getSource())).append("\",");
        sb.append("\"propagation_path\":\"").append(escapeJson(report.getPropagationPath())).append("\",");
        sb.append("\"sink_method\":\"").append(escapeJson(report.getSinkMethod())).append("\",");
        sb.append("\"tainted_data\":\"").append(escapeJson(report.getTaintedData())).append("\",");
        sb.append("\"request_url\":\"").append(escapeJson(report.getRequestUrl())).append("\",");
        sb.append("\"request_method\":\"").append(escapeJson(report.getRequestMethod())).append("\",");
        sb.append("\"testcase_id\":\"").append(escapeJson(report.getTestcaseId())).append("\",");
        sb.append("\"run_id\":\"").append(escapeJson(report.getRunId())).append("\"");
        sb.append("}");
        return sb.toString();
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }
}