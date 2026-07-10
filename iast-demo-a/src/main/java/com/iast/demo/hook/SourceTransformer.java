package com.iast.demo.hook;

import org.objectweb.asm.*;

import java.util.HashSet;
import java.util.Set;

/**
 * Source Transformer —— 在用户输入相关方法出口注入回调
 */
public class SourceTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/SourceHandler";

    private static final Set<String> checkedClasses = new HashSet<String>();
    private static final Set<String> targetClasses = new HashSet<String>();

    public static boolean isTargetClass(String className, byte[] classfileBuffer) {
        if (className.startsWith("com/iast/demo")) return false;
        if (className.startsWith("javax/")) return false;

        if (checkedClasses.contains(className)) {
            return targetClasses.contains(className);
        }

        checkedClasses.add(className);
        ClassReader cr = new ClassReader(classfileBuffer);
        SourceDetector detector = new SourceDetector();
        cr.accept(detector, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        if (detector.isTarget) {
            targetClasses.add(className);
        }
        return detector.isTarget;
    }

    static class SourceDetector extends ClassVisitor {
        boolean isTarget = false;

        public SourceDetector() {
            super(Opcodes.ASM9);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return null;

            if ("getParameter".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                isTarget = true;
            }
            if ("getHeader".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                isTarget = true;
            }
            if ("resolveName".equals(name)
                    && "(Ljava/lang/String;Lorg/springframework/core/MethodParameter;Lorg/springframework/web/context/request/NativeWebRequest;)Ljava/lang/Object;".equals(descriptor)) {
                isTarget = true;
            }
            return null;
        }
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new SourceClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SourceClassVisitor extends ClassVisitor {

        public SourceClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return mv;

            String handlerMethod;
            String handlerDesc;
            if ("getParameter".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                handlerMethod = "onGetParameterExit";
                handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                System.out.println("[IAST Agent] 找到Source目标方法: getParameter");
            } else if ("getHeader".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                handlerMethod = "onGetHeaderExit";
                handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                System.out.println("[IAST Agent] 找到Source目标方法: getHeader");
            } else if ("resolveName".equals(name)
                    && "(Ljava/lang/String;Lorg/springframework/core/MethodParameter;Lorg/springframework/web/context/request/NativeWebRequest;)Ljava/lang/Object;".equals(descriptor)) {
                handlerMethod = "onResolveNameExit";
                handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                System.out.println("[IAST Agent] 找到Source目标方法: resolveName");
            } else {
                return mv;
            }

            return new SourceMethodVisitor(api, mv, handlerMethod, handlerDesc);
        }
    }

    static class SourceMethodVisitor extends MethodVisitor {

        private final String handlerMethod;
        private final String handlerDesc;

        public SourceMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod, String handlerDesc) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
            this.handlerDesc = handlerDesc;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.ARETURN) {
                mv.visitInsn(Opcodes.DUP);
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                mv.visitVarInsn(Opcodes.ALOAD, 1);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod, handlerDesc, false);
            }
            super.visitInsn(opcode);
        }
    }
}
