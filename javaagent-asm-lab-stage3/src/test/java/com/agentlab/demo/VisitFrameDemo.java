package com.agentlab.demo;

import org.objectweb.asm.*;

/**
 * visitFrame() 手动指定 vs COMPUTE_FRAMES 对比演示
 *
 * 两种方式对同一个方法（ProcessBuilder.start()）注入相同的检测代码：
 *   方式 A：COMPUTE_FRAMES → ASM 自动计算栈映射帧
 *   方式 B：手动 visitFrame() → 显式声明每个跳转点的栈状态
 *
 * 运行验证：
 *   mvn test -Dtest=VisitFrameDemo
 */
public class VisitFrameDemo {

    /**
     * 方式 A：COMPUTE_FRAMES（阶段 1-2 一直用的方式）
     *
     * ClassWriter 第二个参数 COMPUTE_FRAMES 告诉 ASM：
     * "帮我自动计算所有 StackMapTable 属性"
     *
     * 优点：简单，不需要了解栈映射帧细节
     * 缺点：计算耗时（约 10 倍），极端复杂方法可能算错
     */
    public static byte[] transformWithComputeFrames(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);  // ★
        cr.accept(new SimpleInjectVisitor(Opcodes.ASM9, cw, false), ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    /**
     * 方式 B：手动 visitFrame()
     *
     * 你必须告诉 JVM 每个跳转目标（Label）处的栈状态。
     * visitFrame() 的三种类型：
     *
     *   F_SAME            → 栈空，局部变量未变   → visitFrame(F_SAME, 0, null, 0, null)
     *   F_SAME1           → 栈有 1 个元素        → visitFrame(F_SAME1, 0, null, 1, new Object[]{"java/lang/String"})
     *   F_APPEND          → 局部变量新增了值      → visitFrame(F_APPEND, n, new Object[]{...}, 0, null)
     *   F_CHOP            → 局部变量减少了值      → visitFrame(F_CHOP, n, null, 0, null)
     *   F_FULL            → 栈和局部变量都变了     → visitFrame(F_FULL, n, locals, m, stack)
     *
     * 优点：快（省去 ASM 计算开销），精确控制
     * 缺点：容易写错导致 VerifyError
     */
    public static byte[] transformWithManualFrame(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        // 只用 COMPUTE_MAXS，不自动计算帧
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        cr.accept(new SimpleInjectVisitor(Opcodes.ASM9, cw, true), ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    /**
     * 简化的注入 Visitor —— 只在方法入口插入一行 System.out.println("injected")
     * 用 visitFrame 标注跳转标签后的栈状态
     */
    static class SimpleInjectVisitor extends ClassVisitor {

        private final boolean manualFrame; // true = 手动 visitFrame, false = COMPUTE_FRAMES

        public SimpleInjectVisitor(int api, ClassVisitor cv, boolean manualFrame) {
            super(api, cv);
            this.manualFrame = manualFrame;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            return new InjectMethodVisitor(api, mv, manualFrame);
        }
    }

    static class InjectMethodVisitor extends MethodVisitor {

        private final boolean manualFrame;
        private final Label afterInject = new Label();

        public InjectMethodVisitor(int api, MethodVisitor mv, boolean manualFrame) {
            super(api, mv);
            this.manualFrame = manualFrame;
        }

        @Override
        public void visitCode() {
            super.visitCode();

            if (manualFrame) {
                // ★ 方式 B：手动声明 visitCode() 后的帧状态
                // visitCode() 时栈为空，局部变量只有 this (slot 0)
                // 类型是 ProcessBuilder，用 F_SAME 即可（栈空，局部变量未变）
                mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
            }

            // 插入: System.out.println("injected")
            mv.visitFieldInsn(Opcodes.GETSTATIC,
                    "java/lang/System", "out", "Ljava/io/PrintStream;");
            mv.visitLdcInsn("injected");
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                    "java/io/PrintStream", "println",
                    "(Ljava/lang/String;)V", false);

            if (manualFrame) {
                // ★ 注入代码执行完毕后，声明跳转目标处的帧状态
                // 此时栈为空，局部变量只有 this
                // 使用 F_SAME：栈空，局部变量与上一帧相同
                mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
            }

            mv.visitLabel(afterInject);
        }
    }

    // ========== 验证入口 ==========

    public static void main(String[] args) throws Exception {
        System.out.println("=== visitFrame() 手动 vs COMPUTE_FRAMES 对比 ===\n");

        // 读取 ProcessBuilder 原始字节码
        byte[] original = java.lang.ProcessBuilder.class
                .getResourceAsStream("ProcessBuilder.class")
                .readAllBytes();

        // 方式 A：COMPUTE_FRAMES
        long t1 = System.nanoTime();
        byte[] bytesA = transformWithComputeFrames(original);
        long t2 = System.nanoTime();
        System.out.println("方式 A (COMPUTE_FRAMES): " + (t2 - t1) / 1000 + " μs, "
                + bytesA.length + " bytes");

        // 方式 B：手动 visitFrame
        long t3 = System.nanoTime();
        byte[] bytesB = transformWithManualFrame(original);
        long t4 = System.nanoTime();
        System.out.println("方式 B (手动 visitFrame):  " + (t4 - t3) / 1000 + " μs, "
                + bytesB.length + " bytes");

        System.out.println("\n结论: 手动 visitFrame() 更快（省去 ASM 计算帧的开销），");
        System.out.println("      但 COMPUTE_FRAMES 更安全（不会写错帧状态导致 VerifyError）。");
        System.out.println("      生产环境 RASP 通常用 COMPUTE_FRAMES，");
        System.out.println("      只有在性能敏感或 COMPUTE_FRAMES 计算出错时才用手动方式。");
    }
}