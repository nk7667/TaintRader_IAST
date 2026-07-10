package com.rasp.agent;

import com.rasp.hooks.ClassLoaderTransformer;
import com.rasp.hooks.DeserializationTransformer;
import com.rasp.hooks.ExpressionEngineTransformer;
import com.rasp.hooks.ProcessBuilderTransformer;
import com.rasp.hooks.RuntimeExecTransformer;
import com.rasp.hooks.ThreadStartTransformer;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

public class StartTransformer implements ClassFileTransformer {

    @Override
    public byte[] transform(ClassLoader loader, String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer) {

        if ("java/lang/ProcessBuilder".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 ProcessBuilder, loader=" + loader);
            return ProcessBuilderTransformer.transform(classfileBuffer);
        }

        if ("java/lang/Runtime".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 Runtime, loader=" + loader);
            return RuntimeExecTransformer.transform(classfileBuffer);
        }

        if ("java/io/ObjectInputStream".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 ObjectInputStream, loader=" + loader);
            return DeserializationTransformer.transform(classfileBuffer);
        }

        if ("javax/script/AbstractScriptEngine".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 AbstractScriptEngine, loader=" + loader);
            return ExpressionEngineTransformer.transform(classfileBuffer);
        }

        if ("java/lang/Class".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 java.lang.Class, loader=" + loader);
            return ClassLoaderTransformer.transform(classfileBuffer);
        }

        if ("java/lang/Thread".equals(className)) {
            System.out.println("[RASP Agent] 拦截到 Thread, loader=" + loader);
            return ThreadStartTransformer.transform(classfileBuffer);
        }

        return null;
    }
}