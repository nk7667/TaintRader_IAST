package com.rasp.rules;

import com.rasp.engine.Rule;
import com.rasp.engine.RuleResult;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 表达式注入检测规则。
 * 检测脚本内容中是否包含 Runtime/exec/ProcessBuilder 等危险代码。
 * 只做 MONITOR，不阻断——eval() 的正常业务场景太多，阻断误报率高。
 */
public class ExpressionInjectionRule implements Rule {

    private volatile boolean enabled = true;
    private final String name;
    private volatile Set<String> dangerousPatterns = new HashSet<>();

    public ExpressionInjectionRule(String name) {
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
    public RuleResult evaluate(String scriptContent) {
        if (scriptContent == null) {
            return RuleResult.ALLOW;
        }
        String lower = scriptContent.toLowerCase();
        for (String pattern : dangerousPatterns) {
            if (lower.contains(pattern)) {
                System.out.println("[RASP] 表达式注入检测: 脚本包含危险模式 '" + pattern + "'");
                return RuleResult.MONITOR;
            }
        }
        return RuleResult.ALLOW;
    }

    @Override
    @SuppressWarnings("unchecked")
    public void updateFromConfig(Map<String, Object> config) {
        if (config.containsKey("enabled")) {
            setEnabled(Boolean.TRUE.equals(config.get("enabled")));
        }
        Object patterns = config.get("dangerous_patterns");
        if (patterns instanceof List) {
            Set<String> set = new HashSet<>();
            for (Object item : (List<?>) patterns) {
                set.add(item.toString().toLowerCase());
            }
            dangerousPatterns = set;
        }
    }
}