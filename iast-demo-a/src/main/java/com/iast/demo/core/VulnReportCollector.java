package com.iast.demo.core;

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
        System.out.println(report.toString());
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
}