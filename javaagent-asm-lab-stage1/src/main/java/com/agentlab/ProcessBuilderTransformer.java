package com.agentlab;

import org.objectweb.asm.*;

/**
 * 使用 ASM 对 ProcessBuilder.start() 方法进行字节码增强
 *
 * 目标：在 start() 方法入口插入 System.out.println("Agent loaded")
 *
 * 字节码等价于：
 *   GETSTATIC java/lang/System.out : Ljava/io/PrintStream;
 *   LDC "Agent loaded"
 *   INVOKEVIRTUAL java/io/PrintStream.println (Ljava/lang/String;)V
 */
public class ProcessBuilderTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        // COMPUTE_FRAMES: 让 ASM 自动计算栈映射帧，避免 Java 6+ 的 VerifyError
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ProcessBuilderVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    /**
     * 自定义 ClassVisitor，只对 start() 方法做增强
     */
    static class ProcessBuilderVisitor extends ClassVisitor {

        public ProcessBuilderVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            // 精确匹配: start() 方法，描述符 ()Ljava/lang/Process;
            if ("start".equals(name) && "()Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[Agent] 找到目标方法: " + name + descriptor);
                return new StartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    /**
     * 自定义 MethodVisitor，在 visitCode() 时插入打印语句
     */
    static class StartMethodVisitor extends MethodVisitor {

        public StartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        /**
         * visitCode() 是方法体的第一条指令被访问时调用。
         * 在这里插入我们的代码，确保它在原始方法逻辑之前执行。
         */
        @Override
        public void visitCode() {
            super.visitCode();

            // --- 插入: System.out.println("Agent loaded") ---

            // 1. 将 System.out (PrintStream) 压入操作数栈
            mv.visitFieldInsn(
                Opcodes.GETSTATIC,
                "java/lang/System",
                "out",
                "Ljava/io/PrintStream;"
            );

            // 2. 将字符串常量 "Agent loaded" 压入操作数栈
            mv.visitLdcInsn("Agent loaded");

            // 3. 调用 PrintStream.println(String)
            mv.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/io/PrintStream",
                "println",
                "(Ljava/lang/String;)V",
                false  // false = 非接口调用
            );

            // 插入完成，后续 visitXxx 调用会正常处理原始方法的字节码
        }
    }
}
