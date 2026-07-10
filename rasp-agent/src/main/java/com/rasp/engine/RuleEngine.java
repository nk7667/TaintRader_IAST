package com.rasp.engine;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class RuleEngine {

    private volatile boolean defenseEnabled = true;
    private final Map<String, List<Rule>> rulesByType = new HashMap<>();

    public void register(String eventType, Rule rule) {
        rulesByType.computeIfAbsent(eventType, k -> new ArrayList<>()).add(rule);
    }

    public void check(String eventType, String payload) {
        if (payload == null || payload.isEmpty()) {
            return;
        }

        List<Rule> rules = rulesByType.get(eventType);
        if (rules == null) {
            return;
        }

        for (Rule rule : rules) {
            if (!rule.isEnabled()) {
                continue;
            }
            RuleResult result = rule.evaluate(payload);
            if (result == RuleResult.ALLOW) {
                continue;
            }
            if (result == RuleResult.BLOCK) {
                if (defenseEnabled) {
                    SecurityException ex = new SecurityException(
                            "RASP 阻断 [" + eventType + "] " + rule.name() + ": " + payload);
                    System.out.println("[RASP] BLOCKED [" + eventType + "] " + payload);
                    ex.printStackTrace(System.out);
                    throw ex;
                } else {
                    System.out.println("[RASP] WOULD_BLOCK [" + eventType + "] " + payload);
                }
            }
            if (result == RuleResult.MONITOR) {
                System.out.println("[RASP] MONITOR [" + eventType + "] " + payload);
            }
            return;
        }

        System.out.println("[RASP] PASSED [" + eventType + "] " + payload);
    }

    public boolean isDefenseEnabled() {
        return defenseEnabled;
    }

    public void setDefenseEnabled(boolean enabled) {
        this.defenseEnabled = enabled;
        System.out.println("[RASP] 防御已" + (enabled ? "开启" : "关闭"));
    }

    public Map<String, List<Rule>> getAllRules() {
        return rulesByType;
    }
}