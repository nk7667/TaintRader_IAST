package com.agentlab;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

/**
 * Java Agent 入口类
 * META-INF/MANIFEST.MF 中通过 Premain-Class 指定
 */
public class AgentMain {

    public static void premain(String agentArgs, Instrumentation inst) {
        System.out.println("[Agent] premain 启动, args=" + agentArgs);

        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader,
                                    String className,
                                    Class<?> classBeingRedefined,
                                    ProtectionDomain protectionDomain,
                                    byte[] classfileBuffer) {
                // 只拦截 ProcessBuilder
                if ("java/lang/ProcessBuilder".equals(className)) {
                    System.out.println("[Agent] 拦截到 ProcessBuilder 加载, loader=" + loader);
                    return ProcessBuilderTransformer.transform(classfileBuffer);
                }
                return null; // 不修改其他类
            }
        });

        System.out.println("[Agent] Transformer 注册完成");
    }
}
