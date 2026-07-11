package com.iast.demo.rule;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 最小 JSON 解析器 + 从 classpath 读取规则文件
 *
 * 不依赖任何外部 JSON 库，手写一个仅支持本项目 JSON 格式的极简解析器。
 * 支持：顶层对象 { ... }，字符串值，布尔值，字符串数组，对象数组。
 * 不依赖 jarPath 参数，直接通过 getResourceAsStream 从 classpath（含 BootstrapClassLoader 搜索路径）读取。
 */
public class JsonRuleLoader {

    private static final String RESOURCE_PATH = "iast-hooks.json";

    /** 加载结果：规则列表 + retransform 类名列表 */
    public static class LoadResult {
        public final List<HookRule> rules;
        public final List<String> retransformClasses;

        public LoadResult(List<HookRule> rules, List<String> retransformClasses) {
            this.rules = Collections.unmodifiableList(rules);
            this.retransformClasses = Collections.unmodifiableList(retransformClasses);
        }
    }

    /**
     * 从 classpath 读取 iast-hooks.json 并解析
     * Agent jar 已通过 appendToBootstrapClassLoaderSearch 加入 Bootstrap 搜索路径，
     * 因此 getResourceAsStream 能找到 jar 内的资源文件。
     * 也兼容 IDE 开发环境（从 src/main/resources 读取）。
     */
    public static LoadResult load() {
        String json = readResource();
        if (json == null) {
            throw new RuntimeException("[IAST] 无法找到规则文件: " + RESOURCE_PATH);
        }
        return parseJson(json);
    }

    private static String readResource() {
        // 尝试从当前类的 ClassLoader（BootstrapClassLoader）读取
        InputStream is = JsonRuleLoader.class.getResourceAsStream("/" + RESOURCE_PATH);
        if (is == null) {
            // fallback: 尝试系统 ClassLoader
            is = ClassLoader.getSystemResourceAsStream(RESOURCE_PATH);
        }
        if (is == null) {
            return null;
        }
        try {
            BufferedReader reader = new BufferedReader(new InputStreamReader(is, "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
            }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            System.err.println("[IAST] 读取 " + RESOURCE_PATH + " 失败: " + e.getMessage());
            return null;
        }
    }

    // ========================= 最小 JSON 解析器 =========================

    static LoadResult parseJson(String json) {
        Parser p = new Parser(json);
        p.skipWhitespace();
        p.expect('{');

        List<String> retransformClasses = null;
        List<HookRule> rules = null;

        while (true) {
            p.skipWhitespace();
            if (p.peek() == '}') {
                p.read();
                break;
            }
            String key = p.readString();
            p.skipWhitespace();
            p.expect(':');
            p.skipWhitespace();

            if ("retransformClasses".equals(key)) {
                retransformClasses = p.parseStringArray();
            } else if ("rules".equals(key)) {
                rules = p.parseRuleArray();
            } else {
                p.skipValue();
            }

            p.skipWhitespace();
            if (p.peek() == ',') {
                p.read();
            }
        }

        if (retransformClasses == null) {
            retransformClasses = new ArrayList<String>();
        }
        if (rules == null) {
            rules = new ArrayList<HookRule>();
        }

        return new LoadResult(rules, retransformClasses);
    }

    // ========================= 内部解析器 =========================

    private static class Parser {
        private final String src;
        private int pos;

        Parser(String src) {
            this.src = src;
            this.pos = 0;
        }

        char peek() {
            return pos < src.length() ? src.charAt(pos) : '\0';
        }

        char read() {
            return pos < src.length() ? src.charAt(pos++) : '\0';
        }

        void expect(char c) {
            if (read() != c) {
                throw new RuntimeException("[IAST] JSON 解析错误: 期望 '" + c + "'，位置 " + (pos - 1));
            }
        }

        void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = read();
                if (c == '"') {
                    break;
                }
                if (c == '\\') {
                    c = read();
                    switch (c) {
                        case '"':  sb.append('"');  break;
                        case '\\': sb.append('\\'); break;
                        case '/':  sb.append('/');  break;
                        case 'n':  sb.append('\n'); break;
                        case 'r':  sb.append('\r'); break;
                        case 't':  sb.append('\t'); break;
                        case 'u':
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                            break;
                        default:
                            sb.append(c);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }

        boolean readBoolean() {
            if (src.startsWith("true", pos)) {
                pos += 4;
                return true;
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return false;
            }
            throw new RuntimeException("[IAST] JSON 解析错误: 期望 boolean，位置 " + pos);
        }

        List<String> parseStringArray() {
            expect('[');
            List<String> list = new ArrayList<String>();
            skipWhitespace();
            if (peek() == ']') {
                read();
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(readString());
                skipWhitespace();
                if (peek() == ',') {
                    read();
                } else {
                    break;
                }
            }
            skipWhitespace();
            expect(']');
            return list;
        }

        List<HookRule> parseRuleArray() {
            expect('[');
            List<HookRule> list = new ArrayList<HookRule>();
            skipWhitespace();
            if (peek() == ']') {
                read();
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(parseRuleObject());
                skipWhitespace();
                if (peek() == ',') {
                    read();
                } else {
                    break;
                }
            }
            skipWhitespace();
            expect(']');
            return list;
        }

        HookRule parseRuleObject() {
            expect('{');

            String type = null;
            String className = null;
            String methodName = null;
            String descriptor = null;
            String handlerClass = null;
            String handlerMethod = null;
            String handlerDescriptor = null;
            String injectPosition = null;
            boolean isStatic = false;

            while (true) {
                skipWhitespace();
                if (peek() == '}') {
                    read();
                    break;
                }
                String key = readString();
                skipWhitespace();
                expect(':');
                skipWhitespace();

                if ("isStatic".equals(key)) {
                    isStatic = readBoolean();
                } else {
                    String value = readString();
                    if ("type".equals(key))                type = value;
                    else if ("className".equals(key))      className = value;
                    else if ("methodName".equals(key))     methodName = value;
                    else if ("descriptor".equals(key))     descriptor = value;
                    else if ("handlerClass".equals(key))   handlerClass = value;
                    else if ("handlerMethod".equals(key))  handlerMethod = value;
                    else if ("handlerDescriptor".equals(key)) handlerDescriptor = value;
                    else if ("injectPosition".equals(key)) injectPosition = value;
                }

                skipWhitespace();
                if (peek() == ',') {
                    read();
                }
            }

            if (type == null || className == null || methodName == null || descriptor == null
                    || handlerClass == null || handlerMethod == null || handlerDescriptor == null
                    || injectPosition == null) {
                throw new RuntimeException("[IAST] JSON 规则对象缺少必要字段");
            }

            return new HookRule(type, className, methodName, descriptor,
                    handlerClass, handlerMethod, handlerDescriptor,
                    injectPosition, isStatic);
        }

        void skipValue() {
            char c = peek();
            if (c == '"') {
                readString();
            } else if (c == '[') {
                read();
                int depth = 1;
                while (depth > 0) {
                    c = read();
                    if (c == '[') depth++;
                    else if (c == ']') depth--;
                    else if (c == '"') readString();
                }
            } else if (c == '{') {
                read();
                int depth = 1;
                while (depth > 0) {
                    c = read();
                    if (c == '{') depth++;
                    else if (c == '}') depth--;
                    else if (c == '"') readString();
                }
            } else if (c == 't' || c == 'f') {
                readBoolean();
            } else {
                while (pos < src.length()) {
                    c = src.charAt(pos);
                    if (c == ',' || c == '}' || c == ']') break;
                    pos++;
                }
            }
        }
    }
}
