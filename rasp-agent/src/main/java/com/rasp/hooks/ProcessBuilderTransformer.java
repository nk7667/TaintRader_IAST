package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * ASM Hook：在 ProcessBuilder.start() 方法入口注入 RaspProtector.checkCommand() 调用。
 *
 * 注入等价 Java 代码：
 *   String cmd = String.join(" ", this.command);
 *   RaspProtector.checkCommand(cmd);
 */
public class ProcessBuilderTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ProcessBuilderVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ProcessBuilderVisitor extends ClassVisitor {

        public ProcessBuilderVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            if ("start".equals(name) && "()Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[RASP Agent] 找到目标方法: start()Ljava/lang/Process;");
                return new StartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class StartMethodVisitor extends MethodVisitor {

        private final Label afterInject = new Label();
        private final Label skipCheck = new Label();

        public StartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // ALOAD 0 → this
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            // GETFIELD this.command → List
            mv.visitFieldInsn(Opcodes.GETFIELD,
                    "java/lang/ProcessBuilder", "command",
                    "Ljava/util/List;");
            // DUP → 保存一份用于 null 检查
            mv.visitInsn(Opcodes.DUP);
            // ASTORE 1 → 存到局部变量 slot 1
            mv.visitVarInsn(Opcodes.ASTORE, 1);

            // IFNULL → null 检查
            mv.visitJumpInsn(Opcodes.IFNULL, skipCheck);

            // ALOAD 1 → list
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            // 调用 list.isEmpty()
            mv.visitMethodInsn(Opcodes.INVOKEINTERFACE,
                    "java/util/List", "isEmpty",
                    "()Z", true);
            // IFNE → 如果为空跳过
            mv.visitJumpInsn(Opcodes.IFNE, skipCheck);

            // --- 拼接命令: String.join(" ", list) ---
            mv.visitLdcInsn(" ");
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "java/lang/String", "join",
                    "(Ljava/lang/CharSequence;Ljava/lang/Iterable;)Ljava/lang/String;",
                    false);

            // --- 调用 RaspProtector.checkCommand(String) ---
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/rasp/RaspProtector", "checkCommand",
                    "(Ljava/lang/String;)V", false);

            mv.visitLabel(skipCheck);
            mv.visitLabel(afterInject);
        }
    }
}