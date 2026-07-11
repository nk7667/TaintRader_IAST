package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Sanitizer Transformer —— 在净化方法出口注入 SanitizerHandler 回调
 *
 * 当前净化点：
 * - Integer.parseInt(String)：字符串转 int，消除注入风险
 * - Long.parseLong(String)：字符串转 long，同理
 *
 * 出口插桩逻辑：
 * 1. DUP 返回值（parseInt 返回 int，需要 I2O 转成 Object）
 * 2. 加载原始参数（第 0 个参数，因为 parseInt 是 static）
 * 3. 调用 SanitizerHandler.onParseIntExit(input, result)
 *
 * 注意：parseInt 返回 int，不是 Object。
 * 需要把 int 装箱成 Integer 才能传给 Handler。
 * ASM 中用 IBOX（invokestatic Integer.valueOf(int)）实现。
 */
public class SanitizerTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/SanitizerHandler";

    public static boolean isTargetClass(String className) {
        return "java/lang/Integer".equals(className) || "java/lang/Long".equals(className);
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new SanitizerClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SanitizerClassVisitor extends ClassVisitor {

        public SanitizerClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            // Integer.parseInt(String)
            if ("parseInt".equals(name)
                    && "(Ljava/lang/String;)I".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: Integer.parseInt");
                return new ParseIntMethodVisitor(api, mv);
            }

            // Long.parseLong(String)
            if ("parseLong".equals(name)
                    && "(Ljava/lang/String;)J".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: Long.parseLong");
                return new ParseLongMethodVisitor(api, mv);
            }

            return mv;
        }
    }

    /**
     * Integer.parseInt(String) 出口插桩
     *
     * 原始栈：[..., input] → [..., int_result]
     * 插桩后：
     *   1. DUP int_result → [int_result, int_result]
     *   2. I2O：int_result 装箱成 Integer → [int_result, Integer_object]
     *   3. 加载 input（ALOAD_0，static 方法第 0 参数）
     *   4. 调用 Handler.onParseIntExit(input, Integer_object)
     *   5. 最终栈恢复为 [int_result]
     */
    static class ParseIntMethodVisitor extends MethodVisitor {
        public ParseIntMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            // 在方法返回前（IRETURN）插入回调
            if (opcode == Opcodes.IRETURN) {
                // 加载 input 参数（static 方法第 0 个参数）
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                // DUP int 返回值并装箱：int → Integer
                mv.visitInsn(Opcodes.DUP);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "java/lang/Integer", "valueOf",
                        "(I)Ljava/lang/Integer;", false);
                // 调用 Handler.onParseIntExit(input, result)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onParseIntExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * Long.parseLong(String) 出口插桩
     * 类似 parseInt，但返回值是 long（J），需要 DUP2 + 装箱
     */
    static class ParseLongMethodVisitor extends MethodVisitor {
        public ParseLongMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.LRETURN) {
                // 加载 input 参数
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                // DUP2 long 返回值（long 占 2 个栈位）并装箱：long → Long
                mv.visitInsn(Opcodes.DUP2);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "java/lang/Long", "valueOf",
                        "(J)Ljava/lang/Long;", false);
                // 调用 Handler.onParseLongExit(input, result)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onParseLongExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }
}