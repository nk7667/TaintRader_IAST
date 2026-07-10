package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * ASM Hook：在 Runtime.exec() 所有 6 个重载入口注入 RaspProtector.checkCommand() 调用。
 *
 * 按第一个参数类型分为两类：
 * 类型 A（String command）：  直接调用 checkCommand(command)
 * 类型 B（String[] cmdarray）：先拼接再调用 checkCommand(String.join(" ", cmdarray))
 */
public class RuntimeExecTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new RuntimeVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class RuntimeVisitor extends ClassVisitor {

        public RuntimeVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            if ("exec".equals(name)) {
                System.out.println("[RASP Agent] 找到目标方法: exec" + descriptor);
                boolean isStringArray = descriptor.startsWith("([Ljava/lang/String;");
                return new ExecMethodVisitor(api, mv, isStringArray);
            }
            return mv;
        }
    }

    static class ExecMethodVisitor extends MethodVisitor {

        private final boolean isStringArray;

        public ExecMethodVisitor(int api, MethodVisitor methodVisitor, boolean isStringArray) {
            super(api, methodVisitor);
            this.isStringArray = isStringArray;
        }

        @Override
        public void visitCode() {
            super.visitCode();

            if (isStringArray) {
                // 类型 B：String.join(" ", cmdarray) → checkCommand
                mv.visitLdcInsn(" ");
                mv.visitVarInsn(Opcodes.ALOAD, 1);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "java/lang/String", "join",
                        "(Ljava/lang/CharSequence;Ljava/lang/Iterable;)Ljava/lang/String;",
                        false);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "com/rasp/RaspProtector", "checkCommand",
                        "(Ljava/lang/String;)V", false);
            } else {
                // 类型 A：直接 checkCommand(command)
                mv.visitVarInsn(Opcodes.ALOAD, 1);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "com/rasp/RaspProtector", "checkCommand",
                        "(Ljava/lang/String;)V", false);
            }
        }
    }
}