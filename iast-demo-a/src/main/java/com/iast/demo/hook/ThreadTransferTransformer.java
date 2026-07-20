package com.iast.demo.hook;

import com.iast.demo.AgentConfig;
import org.objectweb.asm.*;

/**
 * Thread Transfer Transformer —— 跨线程污点传递插桩
 *
 * 支持两种传递机制：
 * 1. Thread.start()：入口插桩，调用 ThreadTransferHandler.onThreadStartEnter(this)
 * 2. ThreadPoolExecutor.execute(Runnable)：入口插桩，替换 Runnable 参数
 *    - ALOAD 1 → INVOKESTATIC wrapIfNeeded → ASTORE 1
 *    - 将原始 Runnable 替换为 TaintRunnableWrapper 包装后的实例
 */
public class ThreadTransferTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/ThreadTransferHandler";

    public static boolean isTargetClass(String className) {
        return AgentConfig.isFeatureEnabled("thread-transfer") && "java/lang/Thread".equals(className);
    }

    /**
     * 检测类是否为 ThreadPoolExecutor（精确匹配）
     * 注意：不包括其子类，因为 execute() 方法定义在 ThreadPoolExecutor 中
     */
    public static boolean isThreadPoolExecutorClass(String className) {
        return AgentConfig.isFeatureEnabled("thread-transfer") && "java/util/concurrent/ThreadPoolExecutor".equals(className);
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ThreadClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ThreadClassVisitor extends ClassVisitor {

        public ThreadClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            // Thread.start()
            if ("start".equals(name) && "()V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到ThreadTransfer目标方法: Thread.start");
                return new ThreadStartMethodVisitor(api, mv);
            }

            // ThreadPoolExecutor.execute(Runnable)
            if ("execute".equals(name) && "(Ljava/lang/Runnable;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到ThreadPoolTransfer目标方法: ThreadPoolExecutor.execute");
                return new ThreadPoolExecuteMethodVisitor(api, mv);
            }

            return mv;
        }
    }

    /** Thread.start() 入口插桩：调用 ThreadTransferHandler.onThreadStartEnter(this) */
    static class ThreadStartMethodVisitor extends MethodVisitor {
        public ThreadStartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onThreadStartEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }

    /**
     * ThreadPoolExecutor.execute(Runnable) 入口插桩：
     * 替换 Runnable 参数为 TaintRunnableWrapper 包装后的实例
     *
     * 插桩逻辑（ENTER）：
     *   ALOAD 1                      // 加载 Runnable 参数
     *   INVOKESTATIC wrapIfNeeded    // ThreadTransferHandler.wrapIfNeeded(Runnable)Runnable
     *   ASTORE 1                     // 替换原始 Runnable 为包装后的
     *
     * 栈变化：[...] -> [..., runnable] -> [..., wrappedRunnable] -> [...]
     */
    static class ThreadPoolExecuteMethodVisitor extends MethodVisitor {
        public ThreadPoolExecuteMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();
            // ALOAD 1: 加载 Runnable 参数（slot 0=this, slot 1=Runnable command）
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            // INVOKESTATIC: ThreadTransferHandler.wrapIfNeeded(Runnable)Runnable
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "wrapIfNeeded",
                    "(Ljava/lang/Runnable;)Ljava/lang/Runnable;", false);
            // ASTORE 1: 替换原始 Runnable 为包装后的
            mv.visitVarInsn(Opcodes.ASTORE, 1);
        }
    }
}
