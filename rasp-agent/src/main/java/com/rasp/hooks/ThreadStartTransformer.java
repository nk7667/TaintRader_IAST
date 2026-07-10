package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * Hook java.lang.Thread.start()，
 * 记录堆栈信息用于后续分析，不阻断（业务线程启动太普遍）。
 */
public class ThreadStartTransformer {

    private static final String TARGET_CLASS = "java/lang/Thread";

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ThreadVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ThreadVisitor extends ClassVisitor {

        public ThreadVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            if ("start".equals(name) && "()V".equals(descriptor)) {
                System.out.println("[RASP Agent] 找到目标方法: Thread.start()V");
                return new StartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class StartMethodVisitor extends MethodVisitor {

        public StartMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // 获取当前线程名
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "java/lang/Thread", "currentThread",
                    "()Ljava/lang/Thread;", false);
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                    "java/lang/Thread", "getName",
                    "()Ljava/lang/String;", false);

            // checkThreadStart(String callerName) → 只记录不阻断
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/rasp/RaspProtector", "checkThreadStart",
                    "(Ljava/lang/String;)V", false);
        }
    }
}