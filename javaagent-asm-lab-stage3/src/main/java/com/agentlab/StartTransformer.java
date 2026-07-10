package com.agentlab;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

/**
 * 阶段 3 Transformer：同时 Hook ProcessBuilder 和 Runtime
 */
public class StartTransformer implements ClassFileTransformer {

    @Override
    public byte[] transform(ClassLoader loader,
                            String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer) {

        if ("java/lang/ProcessBuilder".equals(className)) {
            System.out.println("[Agent Stage3] 拦截到 ProcessBuilder, loader=" + loader);
            return ProcessBuilderTransformer.transform(classfileBuffer);
        }

        if ("java/lang/Runtime".equals(className)) {
            System.out.println("[Agent Stage3] 拦截到 Runtime, loader=" + loader);
            return RuntimeExecTransformer.transform(classfileBuffer);
        }

        return null;
    }
}