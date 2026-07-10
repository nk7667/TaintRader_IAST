package com.rasp.engine;

import java.util.Map;

public interface Rule {
    String name();
    boolean isEnabled();
    void setEnabled(boolean enabled);
    RuleResult evaluate(String payload);

    /**
     * 从 JSON 配置更新规则参数（热加载时调用）。
     * 默认空实现，子类按需覆盖。
     */
    default void updateFromConfig(Map<String, Object> config) {
        if (config.containsKey("enabled")) {
            setEnabled(Boolean.TRUE.equals(config.get("enabled")));
        }
    }
}