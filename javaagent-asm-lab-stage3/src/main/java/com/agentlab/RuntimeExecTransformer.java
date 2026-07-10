package com.agentlab;

import org.objectweb.asm.*;

/**
 * 阶段 3 新增：Hook Runtime.exec() 所有 6 个重载
 *
 * Runtime.exec() 重载分为两类：
 *
 * 类型 A：第一个参数是 String command
 *   exec(String)                              → (Ljava/lang/String;)Ljava/lang/Process;
 *   exec(String, String[])                    → (Ljava/lang/String;[Ljava/lang/String;)Ljava/lang/Process;
 *   exec(String, String[], File)              → (Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;)Ljava/lang/Process;
 *
 * 类型 B：第一个参数是 String[] cmdarray
 *   exec(String[])                            → ([Ljava/lang/String;)Ljava/lang/Process;
 *   exec(String[], String[])                  → ([Ljava/lang/String;[Ljava/lang/String;)Ljava/lang/Process;
 *   exec(String[], String[], File)            → ([Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;)Ljava/lang/Process;
 *
 * 注入等价代码：
 *   类型 A：RaspProtector.checkCommand(command)
 *   类型 B：RaspProtector.checkCommand(String.join(" ", cmdarray))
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
                System.out.println("[Agent Stage3] 找到目标方法: exec" + descriptor);

                // 判断第一个参数是 String 还是 String[]
                boolean isStringArray = descriptor.startsWith("([Ljava/lang/String;");
                return new ExecMethodVisitor(api, mv, isStringArray);
            }
            return mv;
        }
    }

    static class ExecMethodVisitor extends MethodVisitor {

        private final boolean isStringArray; // true = cmdarray, false = command

        public ExecMethodVisitor(int api, MethodVisitor methodVisitor, boolean isStringArray) {
            super(api, methodVisitor);
            this.isStringArray = isStringArray;
        }

        @Override
        public void visitCode() {
            super.visitCode();

            if (isStringArray) {
                // 类型 B：第一个参数是 String[] cmdarray
                // 注入: String.join(" ", cmdarray) → checkCommand

                // LDC " "
                mv.visitLdcInsn(" ");

                // ALOAD 1 → cmdarray（实例方法 slot 0=this, slot 1=第一个参数）
                mv.visitVarInsn(Opcodes.ALOAD, 1);

                // String.join(" ", cmdarray) → 栈: [String]
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "java/lang/String", "join",
                        "(Ljava/lang/CharSequence;Ljava/lang/Iterable;)Ljava/lang/String;",
                        false);

                // RaspProtector.checkCommand(String)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "com/agentlab/RaspProtector", "checkCommand",
                        "(Ljava/lang/String;)V", false);

            } else {
                // 类型 A：第一个参数是 String command
                // 注入: checkCommand(command)

                // ALOAD 1 → command（实例方法 slot 0=this, slot 1=第一个参数）
                mv.visitVarInsn(Opcodes.ALOAD, 1);

                // RaspProtector.checkCommand(String)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "com/agentlab/RaspProtector", "checkCommand",
                        "(Ljava/lang/String;)V", false);
            }
        }
    }
}