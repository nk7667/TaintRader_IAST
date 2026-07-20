package com.iast.demo.hook;

import com.iast.demo.AgentConfig;
import org.objectweb.asm.*;

/**
 * Propagator Transformer —— 传播污点
 */
public class PropagatorTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/PropagatorHandler";

    public static boolean isTargetClass(String className) {
        if (!AgentConfig.isFeatureEnabled("propagator")) return false;
        return "java/lang/String".equals(className)
                || "java/lang/StringBuilder".equals(className)
                || "java/lang/StringBuffer".equals(className)
                || "java/net/URLDecoder".equals(className);
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new PropagatorClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class PropagatorClassVisitor extends ClassVisitor {

        private String className;

        public PropagatorClassVisitor(int api, ClassVisitor classVisitor) {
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
            if ((access & Opcodes.ACC_NATIVE) != 0) return mv;

            String handlerMethod = null;
            int thisLocalIndex = -1;
            int argLocalIndex = -1;
            boolean isStaticMethod = (access & Opcodes.ACC_STATIC) != 0;

            if ("java/lang/String".equals(className)) {
                if ("<init>".equals(name)
                        && descriptor.startsWith("([B") && descriptor.endsWith(")V")) {
                    handlerMethod = "onNewStringFromBytesExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.<init>(byte[]...) descriptor=" + descriptor);
                } else if ("trim".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onTrimExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.trim");
                } else if ("split".equals(name)
                        && "(Ljava/lang/String;)[Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onSplitExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.split");
                } else if ("concat".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onConcatExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.concat");
                } else if ("format".equals(name)
                        && "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onStringFormatExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.format");
                } else if ("replace".equals(name)
                        && "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onStringReplaceExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.replace");
                } else if ("substring".equals(name)
                        && "(I)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onSubstringExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.substring(int)");
                } else if ("toLowerCase".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onCaseConvertExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.toLowerCase");
                } else if ("toUpperCase".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onCaseConvertExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.toUpperCase");
                } else if ("valueOf".equals(name)
                        && "(Ljava/lang/Object;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onStringValueOfExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.valueOf");
                }
            } else if ("java/lang/StringBuilder".equals(className)) {
                if ("append".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/StringBuilder;".equals(descriptor)) {
                    handlerMethod = "onStringBuilderAppendExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.append(String)");
                } else if ("append".equals(name)
                        && "(Ljava/lang/Object;)Ljava/lang/StringBuilder;".equals(descriptor)) {
                    handlerMethod = "onStringBuilderAppendExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.append(Object)");
                } else if ("toString".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onBuilderToStringExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.toString");
                }
            } else if ("java/lang/StringBuffer".equals(className)) {
                if ("append".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/StringBuffer;".equals(descriptor)) {
                    handlerMethod = "onStringBufferAppendExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuffer.append(String)");
                } else if ("toString".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onBuilderToStringExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuffer.toString");
                }
            } else if ("java/net/URLDecoder".equals(className)) {
                if ("decode".equals(name)
                        && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onUrlDecodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: URLDecoder.decode");
                }
            }

            if (handlerMethod != null) {
                boolean isConstructor = "<init>".equals(name);
                return new PropagatorMethodVisitor(api, mv, handlerMethod, isStaticMethod, thisLocalIndex, argLocalIndex, isConstructor);
            }
            return mv;
        }
    }

    static class PropagatorMethodVisitor extends MethodVisitor {

        private final String handlerMethod;
        private final boolean isStaticMethod;
        private final int thisLocalIndex;
        private final int argLocalIndex;
        private final boolean isConstructor;

        public PropagatorMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod,
                                       boolean isStaticMethod, int thisLocalIndex, int argLocalIndex,
                                       boolean isConstructor) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
            this.isStaticMethod = isStaticMethod;
            this.thisLocalIndex = thisLocalIndex;
            this.argLocalIndex = argLocalIndex;
            this.isConstructor = isConstructor;
        }

        @Override
        public void visitInsn(int opcode) {
            if (isConstructor && opcode == Opcodes.RETURN) {
                // 构造函数：this 就是新对象，用 ALOAD 0 推入作为 returnValue
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                loadThisArg();
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod,
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            } else if (!isConstructor && opcode == Opcodes.ARETURN) {
                mv.visitInsn(Opcodes.DUP);
                loadThisArg();
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod,
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }

        private void loadThisArg() {
            if (isStaticMethod || thisLocalIndex < 0) {
                mv.visitInsn(Opcodes.ACONST_NULL);
            } else {
                mv.visitVarInsn(Opcodes.ALOAD, thisLocalIndex);
            }

            if (argLocalIndex < 0) {
                mv.visitInsn(Opcodes.ACONST_NULL);
            } else {
                mv.visitVarInsn(Opcodes.ALOAD, argLocalIndex);
            }
        }
    }
}
