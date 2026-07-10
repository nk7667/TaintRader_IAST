package com.rasp.rules;

import com.rasp.engine.Rule;
import com.rasp.engine.RuleResult;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 类加载检测规则。
 * 检测 Class.forName() 加载的类名是否在反序列化黑名单中，
 * 防止攻击者绕过 readObject 通过反射直接加载危险类。
 */
public class ClassLoaderRule implements Rule {

    private volatile boolean enabled = true;
    private final String name;
    private volatile Set<String> blacklist = new HashSet<>();

    public ClassLoaderRule(String name) {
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