package com.rasp.rules;

import com.rasp.engine.Rule;
import com.rasp.engine.RuleResult;

import java.util.Map;

/**
 * 线程启动监控规则。
 * 不做任何阻断，只记录堆栈用于后续分析。
 */
public class ThreadMonitorRule implements Rule {

    private volatile boolean enabled = true;
    private final String name;

    public ThreadMonitorRule(String name) {
        this.name = name;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public RuleResult evaluate(String callerName) {
        // 始终 MONITOR（记录），不阻断
        return RuleResult.MONITOR;
    }

    @Override
    public void updateFromConfig(Map<String, Object> config) {
        if (config.containsKey("enabled")) {
            setEnabled(Boolean.TRUE.equals(config.get("enabled")));
        }
    }
}