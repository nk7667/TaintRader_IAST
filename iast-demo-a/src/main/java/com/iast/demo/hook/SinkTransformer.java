package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Sink Transformer —— 在 Runtime.exec() 入口注入 SinkHandler 回调
 *
 * ┌─────────────────────────────────────────────────────────────────┐
 * │  插桩点类型：Sink                                                │
 * │  插桩目标：java.lang.Runtime.exec(String)                       │
 * │  插桩方式：入口（方法执行前）—— 检查参数是否为污点                  │
 * │                                                                 │
 * │  ★ 和 RASP 的注入位置完全一致（visitCode），但检测逻辑不同       │
 * │  RASP：cmd.contains(";") → 检查内容                             │
 * │  IAST：TaintContext.isTainted(cmd) → 检查来源                   │
 * └─────────────────────────────────────────────────────────────────┘
 *
 * 这个 Transformer 和 RASP 阶段2/3 的 RuntimeExecTransformer 结构几乎一样：
 * - 相同的目标方法：Runtime.exec(String)
 * - 相同的注入位置：visitCode()（方法入口）
 * - 相同的 Bootstrap 类可见性处理：appendToBootstrapClassLoaderSearch
 * - 唯一差异：调用的是 SinkHandler.onExecEnter() 而非 RaspProtector.checkCommand()
 */
public class SinkTransformer {

    private static final String RUNTIME_CLASS = "java/lang/Runtime";
    private static final String PROCESS_BUILDER_CLASS = "java/lang/ProcessBuilder";
    private static final String HANDLER_CLASS = "com/iast/demo/handler/SinkHandler";

    public static boolean isTargetClass(String className) {
        return RUNTIME_CLASS.equals(className) || PROCESS_BUILDER_CLASS.equals(className);
    }

    /**
     * 注入的等价 Java 代码：
     *   Process exec(String command) {
     *       SinkHandler.onExecEnter(command);  // ← 入口注入
     *       // ... 原始方法体 ...
     *   }
     */
    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new SinkClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SinkClassVisitor extends ClassVisitor {

        public SinkClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            if ("exec".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: " + name + descriptor);
                return new ExecMethodVisitor(api, mv);
            }

            if ("start".equals(name)
                    && "()Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: ProcessBuilder.start");
                return new ProcessBuilderStartMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    /**
     * 在 Runtime.exec(String) 的入口注入 SinkHandler 回调
     *
     * 指令序列（方法体最前面）：
     *   ALOAD 1                          // 加载 command 参数（slot 0 = this, slot 1 = command）
     *   INVOKESTATIC SinkHandler.onExecEnter(Object)V
     *
     * 和 RASP 的 ProcessBuilderTransformer 几乎一样，只是：
     * - 没有 12 条指令的条件跳转（不需要 null 检查，Handler 内部处理）
     * - 没有 SecurityException 阻断（IAST 只观察，不阻断）
     */
    static class ExecMethodVisitor extends MethodVisitor {

        public ExecMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onExecEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }

    static class ProcessBuilderStartMethodVisitor extends MethodVisitor {

        public ProcessBuilderStartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onProcessBuilderStartEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }
}
