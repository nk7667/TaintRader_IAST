package com.agentlab;

import org.objectweb.asm.*;

/**
 * 阶段 2 Transformer：在 ProcessBuilder.start() 入口注入 RaspProtector.checkCommand()
 *
 * 注入的字节码等价于：
 *
 *   List list = this.command;
 *   if (list != null && list.size() > 0) {
 *       String cmd = String.join(" ", list);
 *       RaspProtector.checkCommand(cmd);
 *   }
 *
 * 字节码指令序列：
 *   ALOAD 0                          // this
 *   GETFIELD ProcessBuilder.command   // List
 *   ASTORE 1                          // 存到局部变量1
 *   ALOAD 1
 *   IFNULL skip
 *   ALOAD 1
 *   INVOKEINTERFACE List.isEmpty()Z
 *   IFNE skip
 *   LDC " "                          // 分隔符
 *   ALOAD 1
 *   INVOKESTATIC String.join          // 拼接命令
 *   INVOKESTATIC RaspProtector.checkCommand
 *   skip: (FRAME)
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
                System.out.println("[Agent Stage2] 找到目标方法: " + name + descriptor);
                return new StartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class StartMethodVisitor extends MethodVisitor {

        // 跳转标签：用于 IFNULL 和 IFNE 跳过检测逻辑
        private final Label skipLabel = new Label();

        public StartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // --- 注入: RaspProtector.checkCommand(String.join(" ", this.command)) ---

            // ① ALOAD 0 → 栈: [this]
            mv.visitVarInsn(Opcodes.ALOAD, 0);

            // ② GETFIELD ProcessBuilder.command : List → 栈: [List]
            mv.visitFieldInsn(Opcodes.GETFIELD,
                    "java/lang/ProcessBuilder",
                    "command",
                    "Ljava/util/List;");

            // ③ ASTORE 1 → 把 List 存到局部变量表 slot 1
            mv.visitVarInsn(Opcodes.ASTORE, 1);

            // ④ ALOAD 1 → 栈: [List]
            mv.visitVarInsn(Opcodes.ALOAD, 1);

            // ⑤ IFNULL skip → 如果 list == null，跳过检测
            mv.visitJumpInsn(Opcodes.IFNULL, skipLabel);

            // ⑥ ALOAD 1 → 栈: [List]
            mv.visitVarInsn(Opcodes.ALOAD, 1);

            // ⑦ INVOKEINTERFACE List.isEmpty() → 栈: [boolean]
            mv.visitMethodInsn(Opcodes.INVOKEINTERFACE,
                    "java/util/List",
                    "isEmpty",
                    "()Z",
                    true);

            // ⑧ IFNE skip → 如果 list 为空，跳过检测
            mv.visitJumpInsn(Opcodes.IFNE, skipLabel);

            // ⑨ LDC " " → 栈: [String " "]
            mv.visitLdcInsn(" ");

            // ⑩ ALOAD 1 → 栈: [String, List]
            mv.visitVarInsn(Opcodes.ALOAD, 1);

            // ⑪ INVOKESTATIC String.join(CharSequence, Iterable) → 栈: [String fullCmd]
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "java/lang/String",
                    "join",
                    "(Ljava/lang/CharSequence;Ljava/lang/Iterable;)Ljava/lang/String;",
                    false);

            // ⑫ INVOKESTATIC RaspProtector.checkCommand(String)V → 栈: []
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/agentlab/RaspProtector",
                    "checkCommand",
                    "(Ljava/lang/String;)V",
                    false);

            // ★ 跳转目标：检测逻辑结束后，继续执行原始方法
            mv.visitLabel(skipLabel);

            // visitFrame 由 COMPUTE_FRAMES 自动生成，不需要手动写
        }
    }
}
