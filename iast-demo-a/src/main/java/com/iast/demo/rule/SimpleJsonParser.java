package com.iast.demo.rule;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 最小 JSON 解析器 —— 只支持本项目的特定格式：
 * - 顶层对象 {"key": value}
 * - value 可以是：字符串、布尔值、数组
 * - 数组元素可以是：字符串、对象
 * - 对象只有字符串键和字符串/布尔值
 *
 * 不支持：数字、null、嵌套数组、转义字符（除基本处理）
 * 不依赖任何外部库，适合 Agent BootstrapClassLoader 环境
 */
public class SimpleJsonParser {

    private final String json;
    private int pos;

    public SimpleJsonParser(String json) {
        this.json = json;
        this.pos = 0;
    }

    /** 解析顶层 JSON 对象 */
    public Map<String, Object> parseObject() {
        skipWhitespace();
        expect('{');
        skipWhitespace();

        Map<String, Object> map = new LinkedHashMap<String, Object>();
        if (peek() == '}') {
            pos++;
            return map;
        }

        while (true) {
            skipWhitespace();
            String key = parseString();
            skipWhitespace();
            expect(':');
            skipWhitespace();
            Object value = parseValue();
            map.put(key, value);
            skipWhitespace();
            if (peek() == ',') {
                pos++;
                continue;
            }
            if (peek() == '}') {
                pos++;
                break;
            }
            throw new RuntimeException("Expected ',' or '}' at pos " + pos);
        }
        return map;
    }

    /** 解析值：字符串 / 布尔 / 数组 / 对象 */
    private Object parseValue() {
        skipWhitespace();
        char c = peek();
        if (c == '"') return parseString();
        if (c == '[') return parseArray();
        if (c == '{') return parseNestedObject();
        if (c == 't' || c == 'f') return parseBoolean();
        throw new RuntimeException("Unexpected value start '" + c + "' at pos " + pos);
    }

    /** 解析字符串 */
    private String parseString() {
        expect('"');
        StringBuilder sb = new StringBuilder();
        while (pos < json.length()) {
            char c = json.charAt(pos);
            if (c == '"') {
                pos++;
                return sb.toString();
            }
            if (c == '\\') {
                pos++;
                char next = json.charAt(pos);
                // 只处理最基础的转义
                if (next == '"') sb.append('"');
                else if (next == '\\') sb.append('\\');
                else if (next == 'n') sb.append('\n');
                else if (next == 't') sb.append('\t');
                else sb.append(next);
                pos++;
            } else {
                sb.append(c);
                pos++;
            }
        }
        throw new RuntimeException("Unterminated string");
    }

    /** 解析布尔值 */
    private Boolean parseBoolean() {
        if (json.substring(pos).startsWith("true")) {
            pos += 4;
            return Boolean.TRUE;
        }
        if (json.substring(pos).startsWith("false")) {
            pos += 5;
            return Boolean.FALSE;
        }
        throw new RuntimeException("Expected boolean at pos " + pos);
    }

    /** 解析数组 */
    private List<Object> parseArray() {
        expect('[');
        skipWhitespace();

        List<Object> list = new ArrayList<Object>();
        if (peek() == ']') {
            pos++;
            return list;
        }

        while (true) {
            skipWhitespace();
            Object value = parseValue();
            list.add(value);
            skipWhitespace();
            if (peek() == ',') {
                pos++;
                continue;
            }
            if (peek() == ']') {
                pos++;
                break;
            }
            throw new RuntimeException("Expected ',' or ']' at pos " + pos);
        }
        return list;
    }

    /** 解析嵌套对象（rules 数组里的每个规则对象） */
    private Map<String, Object> parseNestedObject() {
        skipWhitespace();
        expect('{');
        skipWhitespace();

        Map<String, Object> map = new LinkedHashMap<String, Object>();
        if (peek() == '}') {
            pos++;
            return map;
        }

        while (true) {
            skipWhitespace();
            String key = parseString();
            skipWhitespace();
            expect(':');
            skipWhitespace();
            Object value = parseValue();
            map.put(key, value);
            skipWhitespace();
            if (peek() == ',') {
                pos++;
                continue;
            }
            if (peek() == '}') {
                pos++;
                break;
            }
            throw new RuntimeException("Expected ',' or '}' at pos " + pos);
        }
        return map;
    }

    private char peek() {
        return pos < json.length() ? json.charAt(pos) : '\0';
    }

    private void expect(char c) {
        if (peek() != c) {
            throw new RuntimeException("Expected '" + c + "' but got '" + peek() + "' at pos " + pos);
        }
        pos++;
    }

    private void skipWhitespace() {
        while (pos < json.length()) {
            char c = json.charAt(pos);
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                pos++;
            } else {
                break;
            }
        }
    }
}