package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Thread Transfer Transformer —— 在 Thread.start() 入口注入跨线程污点传递回调
 *
 * 插桩逻辑：
 * 1. 方法入口处，加载 this（Thread 对象）
 * 2. 调用 ThreadTransferHandler.onThreadStartEnter(this)
 *
 * 为什么只在 start() 而不是构造函数？
 * - 构造函数时线程还没创建，Thread 对象还没完全初始化
 * - start() 是线程即将启动的时刻，此时传递最准确
 */
public class ThreadTransferTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/ThreadTransferHandler";

    public static boolean isTargetClass(String className) {
        return "java/lang/Thread".equals(className);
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
}