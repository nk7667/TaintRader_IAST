package com.rasp.test;

import java.io.*;

/**
 * 测试反序列化 Hook
 *
 * 测试项：
 * 1. 反序列化正常对象（String）→ 应通过
 * 2. 直接调用规则引擎检测黑名单类名 → 应阻断
 *
 * 注意：完整集成测试需要一个真实的序列化黑名单对象。
 * 由于 Runtime/ProcessBuilder 不可序列化，
 * 完整的阻断测试需要引入 CommonsCollections 等依赖 — 留到后续步骤。
 */
public class DeserializationTest {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Deserialization Hook Test ===\n");

        // 测试 1：反序列化正常对象
        System.out.println("--- 测试 1: 反序列化 String（应通过）---");
        byte[] data = serialize("hello world");
        try {
            ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
            Object obj = ois.readObject();
            System.out.println(">>> 通过: " + obj);
        } catch (SecurityException e) {
            System.out.println("!!! 意外阻断: " + e.getMessage());
        }

        // 测试 2：直接检测黑名单类名
        System.out.println("\n--- 测试 2: 检测黑名单类名（应阻断）---");
        String[] blacklist = {
                "java.lang.Runtime",
                "java.lang.ProcessBuilder",
                "javax.naming.InitialContext",
                "com.sun.rowset.JdbcRowSetImpl",
                "org.apache.commons.collections.Transformer",
                "org.apache.logging.log4j.core.appender.SocketAppender"
        };
        for (String className : blacklist) {
            try {
                com.rasp.RaspProtector.checkDeserialization(className);
                System.out.println("!!! 未阻断: " + className);
            } catch (SecurityException e) {
                System.out.println(">>> 已阻断: " + e.getMessage());
            }
        }

        System.out.println("\n=== Deserialization Hook Test 结束 ===");
    }

    private static byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(obj);
        }
        return baos.toByteArray();
    }
}