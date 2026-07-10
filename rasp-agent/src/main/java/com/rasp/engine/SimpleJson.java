package com.rasp.engine;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 极简 JSON 解析器 —— 只支持我们需要的格式（嵌套对象 + 字符串数组）。
 * 不引入第三方依赖，避免和被测应用的 JSON 库冲突。
 */
public class SimpleJson {

    public static Map<String, Object> parse(String json) {
        return (Map<String, Object>) parseValue(new Parser(json));
    }

    private static Object parseValue(Parser p) {
        p.skipWhitespace();
        if (p.peek() == '{') return parseObject(p);
        if (p.peek() == '"') return parseString(p);
        if (p.peek() == '[') return parseArray(p);
        if (p.peek() == 't' || p.peek() == 'f') return parseBoolean(p);
        throw new RuntimeException("Unexpected char: " + p.peek());
    }

    private static Map<String, Object> parseObject(Parser p) {
        Map<String, Object> map = new HashMap<>();
        p.expect('{');
        while (p.peek() != '}') {
            p.skipWhitespace();
            String key = parseString(p);
            p.skipWhitespace();
            p.expect(':');
            p.skipWhitespace();
            Object value = parseValue(p);
            map.put(key, value);
            p.skipWhitespace();
            if (p.peek() == ',') p.advance();
        }
        p.expect('}');
        return map;
    }

    private static String parseString(Parser p) {
        p.expect('"');
        StringBuilder sb = new StringBuilder();
        while (p.peek() != '"') {
            sb.append(p.advance());
        }
        p.expect('"');
        return sb.toString();
    }

    private static List<String> parseArray(Parser p) {
        List<String> list = new ArrayList<>();
        p.expect('[');
        while (p.peek() != ']') {
            p.skipWhitespace();
            list.add(parseString(p));
            p.skipWhitespace();
            if (p.peek() == ',') p.advance();
        }
        p.expect(']');
        return list;
    }

    private static Boolean parseBoolean(Parser p) {
        if (p.startsWith("true")) {
            for (int i = 0; i < 4; i++) p.advance();
            return true;
        }
        if (p.startsWith("false")) {
            for (int i = 0; i < 5; i++) p.advance();
            return false;
        }
        throw new RuntimeException("Expected true/false at " + p.pos);
    }

    private static class Parser {
        final String json;
        int pos;

        Parser(String json) {
            this.json = json;
            this.pos = 0;
        }

        char peek() {
            return pos < json.length() ? json.charAt(pos) : '\0';
        }

        char advance() {
            return json.charAt(pos++);
        }

        boolean startsWith(String s) {
            return json.startsWith(s, pos);
        }

        void expect(char c) {
            if (peek() != c) {
                throw new RuntimeException("Expected '" + c + "' at " + pos + ", got '" + peek() + "'");
            }
            advance();
        }

        void skipWhitespace() {
            while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) {
                pos++;
            }
        }
    }
}