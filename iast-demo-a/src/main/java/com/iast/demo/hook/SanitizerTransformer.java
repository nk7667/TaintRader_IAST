package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Sanitizer Transformer -- 在净化方法出口注入 SanitizerHandler 回调
 *
 * 当前净化点：
 * - Integer.parseInt(String)：字符串转 int，消除注入风险
 * - Long.parseLong(String)：字符串转 long，同理
 * - PreparedStatement.setString(int, String)：参数化查询，消除 SQL 注入风险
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

    /**
     * 检测类是否实现了 java.sql.PreparedStatement（含 setString 方法）
     *
     * 匹配逻辑：
     * 1. 排除接口本身（java/sql/PreparedStatement 是接口，没有实现代码）
     * 2. 排除接口和抽象类（ACC_INTERFACE | ACC_ABSTRACT）
     * 3. 扫描方法，找到 setString 且描述符以 (ILjava/lang/String;) 开头
     */
    public static boolean isPreparedStatementClass(String className, byte[] classfileBuffer) {
        // 排除接口本身
        if ("java/sql/PreparedStatement".equals(className)) return false;

        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            int access = cr.getAccess();
            // 排除接口和抽象类
            if ((access & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return false;

            // 扫描方法，查找 setString(ILjava/lang/String;)
            final boolean[] found = {false};
            cr.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int acc, String name, String descriptor,
                                                  String signature, String[] exceptions) {
                    if ("setString".equals(name)
                            && descriptor.startsWith("(ILjava/lang/String;)")) {
                        found[0] = true;
                    }
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            return found[0];
        } catch (Exception e) {
            return false;
        }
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

            // PreparedStatement.setString(int, String)
            if ("setString".equals(name)
                    && "(ILjava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setString");
                return new SetStringMethodVisitor(api, mv);
            }

            return mv;
        }
    }

    /**
     * Integer.parseInt(String) 出口插桩
     *
     * 原始栈：[..., input] -> [..., int_result]
     * 插桩后（在 IRETURN 之前）：
     *   1. ALOAD 0：加载 input 参数（static 方法第 0 参数）
     *   2. DUP：复制 int 返回值 -> [int_result, int_result]
     *   3. IBOX：int_result 装箱成 Integer -> [int_result, Integer_object]
     *   4. 调用 Handler.onParseIntExit(input, Integer_object)
     *   5. 最终栈恢复为 [int_result]
     *
     * 注意：ALOAD 0 在 DUP 之前，因为 DUP 复制的是栈顶的 int 返回值
     * 栈变化：[..., int_result] -> [..., input, int_result, int_result]
     *         -> [..., input, int_result, Integer_object]
     *         -> [..., int_result]  (Handler 消耗2个参数)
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
                // DUP int 返回值并装箱：int -> Integer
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
                // DUP2 long 返回值（long 占 2 个栈位）并装箱：long -> Long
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

    /**
     * PreparedStatement.setString(int, String) 出口插桩
     *
     * setString 是 void 方法，返回前是 RETURN（不是 ARETURN）
     * 插桩逻辑：
     *   1. ALOAD 0 (this - PreparedStatement 实例)
     *   2. ALOAD 2 (String value 参数：slot 0=this, slot 1=int index, slot 2=String value)
     *   3. 调用 SanitizerHandler.onSetStringExit(pstmt, value)
     */
    static class SetStringMethodVisitor extends MethodVisitor {
        public SetStringMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            // setString 是 void 方法，返回指令是 RETURN
            if (opcode == Opcodes.RETURN) {
                // ALOAD 0: this (PreparedStatement 实例)
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                // ALOAD 2: String value (slot 0=this, slot 1=int index, slot 2=String value)
                mv.visitVarInsn(Opcodes.ALOAD, 2);
                // 调用 SanitizerHandler.onSetStringExit(pstmt, value)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onSetStringExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
