package com.iast.demo.rule;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Hook 规则加载器 —— 从 JSON 配置文件读取规则
 *
 * 使用手写最小 JSON 解析器，不依赖外部库。
 * Agent 运行在 BootstrapClassLoader 下，外部 JSON 库可能有可见性问题。
 */
public class HookRuleLoader {

    private static final String CONFIG_FILE = "/hook-rules.json";

    /** 加载全部规则 */
    public static List<HookRule> loadRules() {
        String json = readConfigFile();
        return parseRules(json);
    }

    /** 加载 retransform 类列表 */
    public static List<String> loadRetransformClasses() {
        String json = readConfigFile();
        return parseRetransformClasses(json);
    }

    // ========================= 文件读取 =========================

    private static String readConfigFile() {
        StringBuilder sb = new StringBuilder();
        try {
            InputStream is = HookRuleLoader.class.getResourceAsStream(CONFIG_FILE);
            if (is == null) {
                System.err.println("[IAST Agent] 配置文件未找到: " + CONFIG_FILE);
                return "";
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(is, "UTF-8"));
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line.trim());
            }
            reader.close();
        } catch (Exception e) {
            System.err.println("[IAST Agent] 读取配置文件异常: " + e.getMessage());
        }
        return sb.toString();
    }

    // ========================= 最小 JSON 解析器 =========================

    /** 解析 rules 数组 */
    private static List<HookRule> parseRules(String json) {
        List<HookRule> rules = new ArrayList<HookRule>();

        // 找到 "rules":[  的起始位置
        int rulesStart = json.indexOf("\"rules\"");
        if (rulesStart < 0) return rules;

        int arrayStart = json.indexOf('[', rulesStart);
        int arrayEnd = json.indexOf(']', arrayStart);
        if (arrayStart < 0 || arrayEnd < 0) return rules;

        String arrayContent = json.substring(arrayStart + 1, arrayEnd);

        // 逐个解析 {...} 对象
        int pos = 0;
        while (pos < arrayContent.length()) {
            int objStart = arrayContent.indexOf('{', pos);
            if (objStart < 0) break;
            int objEnd = arrayContent.indexOf('}', objStart);
            if (objEnd < 0) break;

            String obj = arrayContent.substring(objStart + 1, objEnd);
            HookRule rule = parseRuleObject(obj);
            if (rule != null) {
                rules.add(rule);
            }
            pos = objEnd + 1;
        }

        System.out.println("[IAST Agent] 从 JSON 加载了 " + rules.size() + " 条 Hook 规则");
        return Collections.unmodifiableList(rules);
    }

    /** 解析单个规则对象 */
    private static HookRule parseRuleObject(String obj) {
        String type           = extractStringValue(obj, "type");
        String className      = extractStringValue(obj, "className");
        String methodName     = extractStringValue(obj, "methodName");
        String descriptor     = extractStringValue(obj, "descriptor");
        String handlerClass   = extractStringValue(obj, "handlerClass");
        String handlerMethod  = extractStringValue(obj, "handlerMethod");
        String handlerDesc    = extractStringValue(obj, "handlerDescriptor");
        String injectPosition = extractStringValue(obj, "injectPosition");
        boolean isStatic      = extractBooleanValue(obj, "isStatic");

        if (type == null || methodName == null) {
            System.err.println("[IAST Agent] 规则字段缺失，跳过: " + obj);
            return null;
        }

        return new HookRule(type, className, methodName, descriptor,
                handlerClass, handlerMethod, handlerDesc,
                injectPosition, isStatic);
    }

    /** 解析 retransformClasses 数组 */
    private static List<String> parseRetransformClasses(String json) {
        List<String> classes = new ArrayList<String>();

        int keyStart = json.indexOf("\"retransformClasses\"");
        if (keyStart < 0) return classes;

        int arrayStart = json.indexOf('[', keyStart);
        int arrayEnd = json.indexOf(']', arrayStart);
        if (arrayStart < 0 || arrayEnd < 0) return classes;

        String arrayContent = json.substring(arrayStart + 1, arrayEnd);

        // 逐个提取字符串值
        int pos = 0;
        while (pos < arrayContent.length()) {
            int quoteStart = arrayContent.indexOf('"', pos);
            if (quoteStart < 0) break;
            int quoteEnd = arrayContent.indexOf('"', quoteStart + 1);
            if (quoteEnd < 0) break;

            classes.add(arrayContent.substring(quoteStart + 1, quoteEnd));
            pos = quoteEnd + 1;
        }

        return Collections.unmodifiableList(classes);
    }

    // ========================= 基础解析工具 =========================

    /** 从 JSON 对象字符串中提取指定 key 的字符串值 */
    private static String extractStringValue(String obj, String key) {
        String searchKey = "\"" + key + "\"";
        int keyPos = obj.indexOf(searchKey);
        if (keyPos < 0) return null;

        // 找到冒号后的值
        int colonPos = obj.indexOf(':', keyPos + searchKey.length());
        if (colonPos < 0) return null;

        // 找到值的起始引号
        int valueStart = obj.indexOf('"', colonPos + 1);
        if (valueStart < 0) return null;

        // 找到值的结束引号（不处理转义，配置文件不含需要转义的字符）
        int valueEnd = obj.indexOf('"', valueStart + 1);
        if (valueEnd < 0) return null;

        return obj.substring(valueStart + 1, valueEnd);
    }

    /** 从 JSON 对象字符串中提取指定 key 的 boolean 值 */
    private static boolean extractBooleanValue(String obj, String key) {
        String searchKey = "\"" + key + "\"";
        int keyPos = obj.indexOf(searchKey);
        if (keyPos < 0) return false;

        int colonPos = obj.indexOf(':', keyPos + searchKey.length());
        if (colonPos < 0) return false;

        // 检查冒号后紧跟的内容是 true 还是 false
        String remaining = obj.substring(colonPos + 1).trim();
        return remaining.startsWith("true");
    }
}
