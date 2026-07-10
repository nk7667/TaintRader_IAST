package com.rasp.rules;

import com.rasp.engine.Rule;
import com.rasp.engine.RuleResult;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class CommandInjectionRule implements Rule {

    private volatile boolean enabled = true;
    private final String name;
    private volatile Set<String> dangerousChars = new HashSet<>(Arrays.asList(";", "|", "&"));
    private volatile String whitelistPrefix = "ping";

    public CommandInjectionRule(String name) {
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
    public RuleResult evaluate(String payload) {
        if (payload.startsWith(whitelistPrefix)) {
            return RuleResult.ALLOW;
        }
        for (String ch : dangerousChars) {
            if (payload.contains(ch)) {
                return RuleResult.BLOCK;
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
        Object wl = config.get("whitelist");
        if (wl instanceof List && !((List<?>) wl).isEmpty()) {
            whitelistPrefix = ((List<?>) wl).get(0).toString();
        }
        Object dc = config.get("dangerous");
        if (dc instanceof List) {
            Set<String> set = new HashSet<>();
            for (Object item : (List<?>) dc) {
                set.add(item.toString());
            }
            dangerousChars = set;
        }
    }
}