package com.agentlab;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

/**
 * 独立的 ClassFileTransformer（必须独立为外部类，不能用匿名内部类）
 *
 * 原因：appendToBootstrapClassLoaderSearch 后，
 * Bootstrap ClassLoader 也会加载 Agent 中的类。
 * 匿名内部类（AgentMain$1）会同时存在于 Bootstrap 和 App ClassLoader 中，
 * 导致 IllegalAccessError："class is in unnamed module of loader 'bootstrap'"
 */
public class StartTransformer implements ClassFileTransformer {

    @Override
    public byte[] transform(ClassLoader loader,
                            String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer) {
        if ("java/lang/ProcessBuilder".equals(className)) {
            System.out.println("[Agent Stage2] 拦截到 ProcessBuilder 加载, loader=" + loader);
            return ProcessBuilderTransformer.transform(classfileBuffer);
        }
        return null;
    }
}
