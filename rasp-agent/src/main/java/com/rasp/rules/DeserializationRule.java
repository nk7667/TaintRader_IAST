package com.rasp.rules;

import com.rasp.engine.Rule;
import com.rasp.engine.RuleResult;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class DeserializationRule implements Rule {

    private volatile boolean enabled = true;
    private final String name;
    private volatile Set<String> blacklist = new HashSet<>();

    public DeserializationRule(String name) {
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
    public RuleResult evaluate(String className) {
        if (className == null) {
            return RuleResult.ALLOW;
        }
        if (blacklist.contains(className)) {
            return RuleResult.BLOCK;
        }
        return RuleResult.ALLOW;
    }

    @Override
    @SuppressWarnings("unchecked")
    public void updateFromConfig(Map<String, Object> config) {
        if (config.containsKey("enabled")) {
            setEnabled(Boolean.TRUE.equals(config.get("enabled")));
        }
        Object bl = config.get("blacklist");
        if (bl instanceof List) {
            Set<String> set = new HashSet<>();
            for (Object item : (List<?>) bl) {
                set.add(item.toString());
            }
            blacklist = set;
        }
    }
}