package com.iast.demo.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 漏洞报告收集器 —— 基于 ThreadLocal 实现请求级隔离
 *
 * 每个HTTP请求线程拥有独立的报告列表，
 * 请求结束时调用 clear() 清理，避免内存泄漏。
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
     * 添加一条漏洞报告，同时打印到控制台
     */
    public static void addReport(VulnerabilityReport report) {
        reports.get().add(report);
        System.out.println(report.toString());
    }

    /**
     * 获取当前请求的所有漏洞报告（不可修改的视图）
     */
    public static List<VulnerabilityReport> getReports() {
        return Collections.unmodifiableList(reports.get());
    }

    /**
     * 清空当前请求的报告列表，在HTTP请求结束时调用
     */
    public static void clear() {
        reports.get().clear();
    }
}
