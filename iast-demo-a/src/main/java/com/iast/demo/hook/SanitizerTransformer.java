package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Sanitizer Transformer -- 在净化方法出口注入 SanitizerHandler 回调
 *
 * 当前仅保留 PreparedStatement.setString(int, String) 作为净化点。
 * primitive 返回值方法（如 Integer.parseInt / Long.parseLong）的出口插桩已移除，
 * 因其在 Linux/JDK17 + simple-vuln-lab 场景下会触发 HotSpot C1 崩溃。
 */
public class SanitizerTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/SanitizerHandler";

    public static boolean isTargetClass(String className) {
        // URLEncoder
        if ("java/net/URLEncoder".equals(className)) {
            return true;
        }
        // ESAPI Encoder 类
        if (className != null && className.contains("esapi") && className.contains("Encoder")) {
            return true;
        }
        // Spring HtmlUtils
        if ("org/springframework/web/util/HtmlUtils".equals(className)) {
            return true;
        }
        // Apache Commons Lang StringEscapeUtils
        if ("org/apache/commons/lang/StringEscapeUtils".equals(className)) {
            return true;
        }
        return false;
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
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new SanitizerClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SanitizerClassVisitor extends ClassVisitor {

        private String className;

        public SanitizerClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            this.className = name;
            super.visit(version, access, name, signature, superName, interfaces);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            // PreparedStatement.setString(int, String)
            if ("setString".equals(name)
                    && "(ILjava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setString");
                return new SetStringMethodVisitor(api, mv);
            }

            // PreparedStatement.setObject(int, Object)
            if ("setObject".equals(name)
                    && descriptor.startsWith("(ILjava/lang/Object;)")) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setObject");
                return new SetObjectMethodVisitor(api, mv);
            }

            // PreparedStatement primitive setters (setInt/setLong/.../setBigDecimal/setDate/setTimestamp)
            MethodVisitor primitiveVisitor = createPrimitiveSetterVisitor(mv, name, descriptor);
            if (primitiveVisitor != null) {
                return primitiveVisitor;
            }

            // URLEncoder.encode(String, String) — static method
            if ("java/net/URLEncoder".equals(className)
                    && "encode".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: URLEncoder.encode");
                return new EsapiEncodeMethodVisitor(api, mv, "onUrlEncodeExit");
            }

            // ESAPI Encoder.encodeForSQL/encodeForHTML/encodeForJavaScript
            if (className != null && className.contains("esapi") && className.contains("Encoder")) {
                if ("encodeForSQL".equals(name)
                        && descriptor.startsWith("(L") && descriptor.endsWith(")Ljava/lang/String;")) {
                    System.out.println("[IAST Agent] 找到Sanitizer目标方法: ESAPI.encodeForSQL");
                    return new EsapiEncodeMethodVisitor(api, mv, "onEncodeForSQLExit");
                }
                if ("encodeForHTML".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sanitizer目标方法: ESAPI.encodeForHTML");
                    return new EsapiEncodeMethodVisitor(api, mv, "onEncodeForHTMLExit");
                }
                if ("encodeForJavaScript".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sanitizer目标方法: ESAPI.encodeForJavaScript");
                    return new EsapiEncodeMethodVisitor(api, mv, "onEncodeForJavaScriptExit");
                }
                // ESAPI Encoder.encodeForOS(Codec, String) → String
                // 用于安全编码操作系统命令参数，descriptor 形如 (Lorg/owasp/codec/Codec;Ljava/lang/String;)Ljava/lang/String;
                if ("encodeForOS".equals(name)
                        && descriptor.startsWith("(L") && descriptor.endsWith(")Ljava/lang/String;")) {
                    System.out.println("[IAST Agent] 找到Sanitizer目标方法: ESAPI.encodeForOS");
                    return new EsapiEncodeMethodVisitor(api, mv, "onEncodeForOSExit");
                }
            }

            // Spring HtmlUtils.htmlEscape(String) → String (static method)
            if ("org/springframework/web/util/HtmlUtils".equals(className)
                    && "htmlEscape".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: HtmlUtils.htmlEscape");
                return new HtmlEscapeMethodVisitor(api, mv);
            }

            // Apache Commons Lang StringEscapeUtils.escapeHtml(String) → String (static method)
            if ("org/apache/commons/lang/StringEscapeUtils".equals(className)
                    && "escapeHtml".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: StringEscapeUtils.escapeHtml");
                return new HtmlEscapeMethodVisitor(api, mv);
            }

            return mv;
        }

        /**
         * 为 PreparedStatement primitive setter 方法创建对应的 MethodVisitor
         *
         * primitive 类型 (int/long/float/double/short/byte/boolean) 需要装箱为 Object
         * wrapper 类型 (BigDecimal/Date/Timestamp) 是引用类型，直接 ALOAD
         *
         * 所有这些方法的参数布局相同：slot 0=this, slot 1=int index, slot 2=value
         *
         * @return 对应的 MethodVisitor，如果不匹配则返回 null
         */
        private MethodVisitor createPrimitiveSetterVisitor(MethodVisitor mv, String name, String descriptor) {
            // 引用类型 — 无需装箱，value 在 slot 2 是引用
            if ("setBigDecimal".equals(name) && "(ILjava/math/BigDecimal;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setBigDecimal");
                return new SetPrimitiveMethodVisitor(api, mv, true, -1, null, null);
            }
            if ("setDate".equals(name) && "(ILjava/sql/Date;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setDate");
                return new SetPrimitiveMethodVisitor(api, mv, true, -1, null, null);
            }
            if ("setTimestamp".equals(name) && "(ILjava/sql/Timestamp;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setTimestamp");
                return new SetPrimitiveMethodVisitor(api, mv, true, -1, null, null);
            }
            // primitive 类型 — 需要装箱
            if ("setInt".equals(name) && "(II)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setInt");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.ILOAD,
                        "java/lang/Integer", "(I)Ljava/lang/Integer;");
            }
            if ("setLong".equals(name) && "(IJ)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setLong");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.LLOAD,
                        "java/lang/Long", "(J)Ljava/lang/Long;");
            }
            if ("setFloat".equals(name) && "(IF)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setFloat");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.FLOAD,
                        "java/lang/Float", "(F)Ljava/lang/Float;");
            }
            if ("setDouble".equals(name) && "(ID)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setDouble");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.DLOAD,
                        "java/lang/Double", "(D)Ljava/lang/Double;");
            }
            if ("setShort".equals(name) && "(IS)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setShort");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.ILOAD,
                        "java/lang/Short", "(S)Ljava/lang/Short;");
            }
            if ("setByte".equals(name) && "(IB)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setByte");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.ILOAD,
                        "java/lang/Byte", "(B)Ljava/lang/Byte;");
            }
            if ("setBoolean".equals(name) && "(IZ)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sanitizer目标方法: PreparedStatement.setBoolean");
                return new SetPrimitiveMethodVisitor(api, mv, false, Opcodes.ILOAD,
                        "java/lang/Boolean", "(Z)Ljava/lang/Boolean;");
            }
            return null;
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

    /**
     * PreparedStatement.setObject(int, Object) 出口插桩
     */
    static class SetObjectMethodVisitor extends MethodVisitor {
        public SetObjectMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN) {
                mv.visitVarInsn(Opcodes.ALOAD, 0); // this
                mv.visitVarInsn(Opcodes.ALOAD, 2); // Object value
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onSetObjectExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * PreparedStatement primitive setter 出口插桩
     *
     * 覆盖 setInt/setLong/setFloat/setDouble/setShort/setByte/setBoolean（需装箱）
     * 和 setBigDecimal/setDate/setTimestamp（引用类型，无需装箱）
     *
     * 所有这些方法的参数布局相同：slot 0=this, slot 1=int index, slot 2=value
     *
     * 插桩逻辑（void 方法，RETURN 前注入）：
     *   1. ALOAD 0 (this - PreparedStatement 实例)
     *   2. 加载 value：
     *      - 引用类型：ALOAD 2
     *      - primitive 类型：按类型使用 ILOAD/LLOAD/FLOAD/DLOAD 2，然后装箱为对应 wrapper
     *   3. 调用 SanitizerHandler.onSetPrimitiveExit(pstmt, value)
     *
     * 注意：short/byte/boolean 在局部变量表中以 int 存储，使用 ILOAD 加载，
     * JVM 验证器允许将 int 栈值传递给接受 short/byte/boolean 的 valueOf 方法。
     */
    static class SetPrimitiveMethodVisitor extends MethodVisitor {
        private final boolean isReference;
        private final int loadOpcode;
        private final String boxingOwner;
        private final String boxingDesc;

        public SetPrimitiveMethodVisitor(int api, MethodVisitor methodVisitor,
                                         boolean isReference, int loadOpcode,
                                         String boxingOwner, String boxingDesc) {
            super(api, methodVisitor);
            this.isReference = isReference;
            this.loadOpcode = loadOpcode;
            this.boxingOwner = boxingOwner;
            this.boxingDesc = boxingDesc;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN) {
                mv.visitVarInsn(Opcodes.ALOAD, 0); // this (PreparedStatement 实例)
                if (isReference) {
                    mv.visitVarInsn(Opcodes.ALOAD, 2); // 引用类型 value
                } else {
                    mv.visitVarInsn(loadOpcode, 2); // primitive value
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                            boxingOwner, "valueOf", boxingDesc, false); // 装箱为 wrapper
                }
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onSetPrimitiveExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * ESAPI Encoder 编码方法出口插桩
     * encodeForSQL/encodeForHTML/encodeForJavaScript 都是 (String)→String 或 (Codec,String)→String
     * 在 ARETURN 前插入回调：传递 returnValue(this stack top) + encoder(this) + input(param)
     */
    static class EsapiEncodeMethodVisitor extends MethodVisitor {
        private final String handlerMethod;

        public EsapiEncodeMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.ARETURN) {
                // 栈顶是 returnValue，DUP 保留一份供 ARETURN 使用
                // 栈变化: [..., returnValue] -> [..., returnValue, returnValue]
                mv.visitInsn(Opcodes.DUP);
                mv.visitVarInsn(Opcodes.ALOAD, 0); // this (encoder)
                mv.visitVarInsn(Opcodes.ALOAD, 1); // input (第一个参数)
                // 调用 handler(returnValue_copy, encoder, input) - 消耗 DUP 的那份
                // 栈变化: [..., returnValue, returnValue, this, input]
                //       -> [..., returnValue]  (handler 消耗3个参数)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod,
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
                // 此时栈: [..., returnValue]，ARETURN 可正常返回
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * Spring HtmlUtils.htmlEscape(String) 出口插桩 (static method)
     * 在 ARETURN 前插入回调：传递 returnValue + input
     * static 方法无 this，slot 0 = input (String)
     */
    static class HtmlEscapeMethodVisitor extends MethodVisitor {
        public HtmlEscapeMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.ARETURN) {
                // DUP returnValue
                mv.visitInsn(Opcodes.DUP);
                // ALOAD 0: input (static method, first arg)
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                // 调用 handler(returnValue_copy, input)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onHtmlEscapeExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
