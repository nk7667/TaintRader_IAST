package com.agentlab;

import org.objectweb.asm.*;

/**
 * 阶段 3 ProcessBuilder Transformer（沿用阶段 2 逻辑）
 *
 * 注入：RaspProtector.checkCommand(String.join(" ", this.command))
 * 含 null 检查 + 空列表检查 + 条件跳转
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
                System.out.println("[Agent Stage3] 找到目标方法: start()Ljava/lang/Process;");
                return new StartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class StartMethodVisitor extends MethodVisitor {

        private final Label skipLabel = new Label();

        public StartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // ① ALOAD 0 → this
            mv.visitVarInsn(Opcodes.ALOAD, 0);

            // ② GETFIELD command → List
            mv.visitFieldInsn(Opcodes.GETFIELD,
                    "java/lang/ProcessBuilder", "command", "Ljava/util/List;");

            // ③ ASTORE 1 → 保存到局部变量
            mv.visitVarInsn(Opcodes.ASTORE, 1);

            // ④ ALOAD 1
            mv.visitVarInsn(Opcodes.ALOAD, 1);

            // ⑤ IFNULL skip
            mv.visitJumpInsn(Opcodes.IFNULL, skipLabel);

            // ⑥ ALOAD 1 + ⑦ isEmpty() + ⑧ IFNE skip
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKEINTERFACE,
                    "java/util/List", "isEmpty", "()Z", true);
            mv.visitJumpInsn(Opcodes.IFNE, skipLabel);

            // ⑨ LDC " " + ⑩ ALOAD 1 + ⑪ String.join
            mv.visitLdcInsn(" ");
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "java/lang/String", "join",
                    "(Ljava/lang/CharSequence;Ljava/lang/Iterable;)Ljava/lang/String;", false);

            // ⑫ checkCommand
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/agentlab/RaspProtector", "checkCommand",
                    "(Ljava/lang/String;)V", false);

            mv.visitLabel(skipLabel);
        }
    }
}
