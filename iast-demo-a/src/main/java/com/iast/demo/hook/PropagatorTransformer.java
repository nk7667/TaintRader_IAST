package com.iast.demo.hook;

import org.objectweb.asm.*;

/**
 * Propagator Transformer —— 传播污点
 */
public class PropagatorTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/PropagatorHandler";

    public static boolean isTargetClass(String className) {
        return "java/lang/String".equals(className)
                || "java/lang/StringBuilder".equals(className)
                || "java/lang/StringBuffer".equals(className)
                || "java/net/URLDecoder".equals(className);
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new PropagatorClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class PropagatorClassVisitor extends ClassVisitor {

        public PropagatorClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if ((access & Opcodes.ACC_NATIVE) != 0) return mv;

            String handlerMethod = null;

            if ("concat".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                handlerMethod = "onConcatExit";
                System.out.println("[IAST Agent] 找到Propagator目标方法: String.concat");
            } else if ("append".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/StringBuilder;".equals(descriptor)) {
                handlerMethod = "onStringBuilderAppendExit";
                System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.append(String)");
            } else if ("append".equals(name)
                    && "(Ljava/lang/Object;)Ljava/lang/StringBuilder;".equals(descriptor)) {
                handlerMethod = "onStringBuilderAppendExit";
                System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.append(Object)");
            } else if ("append".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/StringBuffer;".equals(descriptor)) {
                handlerMethod = "onStringBufferAppendExit";
                System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuffer.append(String)");
            } else if ("decode".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                handlerMethod = "onUrlDecodeExit";
                System.out.println("[IAST Agent] 找到Propagator目标方法: URLDecoder.decode");
            }

            if (handlerMethod != null) {
                boolean isStaticMethod = (access & Opcodes.ACC_STATIC) != 0;
                return new PropagatorMethodVisitor(api, mv, handlerMethod, isStaticMethod);
            }
            return mv;
        }

        private String className;

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            this.className = name;
            super.visit(version, access, name, signature, superName, interfaces);
        }

        private String getClassName() {
            return className;
        }
    }

    static class PropagatorMethodVisitor extends MethodVisitor {

        private final String handlerMethod;
        private final boolean isStaticMethod;

        public PropagatorMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod, boolean isStaticMethod) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
            this.isStaticMethod = isStaticMethod;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.ARETURN) {
                mv.visitInsn(Opcodes.DUP);
                if (isStaticMethod) {
                    mv.visitInsn(Opcodes.ACONST_NULL);
                    mv.visitVarInsn(Opcodes.ALOAD, 0);
                } else {
                    mv.visitVarInsn(Opcodes.ALOAD, 0);
                    mv.visitVarInsn(Opcodes.ALOAD, 1);
                }
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod,
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
