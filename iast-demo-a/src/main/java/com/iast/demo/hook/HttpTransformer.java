package com.iast.demo.hook;

import org.objectweb.asm.*;

import java.util.HashSet;
import java.util.Set;

/**
 * Http Transformer —— 在 Servlet.service() / Filter.doFilter() / DispatcherServlet.doDispatch() 入口+出口注入回调
 */
public class HttpTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/HttpHandler";

    private static final Set<String> checkedClasses = new HashSet<>();
    private static final Set<String> targetClasses = new HashSet<>();

    public static boolean isTargetClass(String className, byte[] classfileBuffer) {
        if (checkedClasses.contains(className)) {
            return targetClasses.contains(className);
        }

        checkedClasses.add(className);
        boolean isTarget = checkClassForHttpMethods(classfileBuffer);
        if (isTarget) {
            targetClasses.add(className);
        }
        return isTarget;
    }

    private static boolean checkClassForHttpMethods(byte[] classfileBuffer) {
        ClassReader cr = new ClassReader(classfileBuffer);
        HttpDetector detector = new HttpDetector();
        cr.accept(detector, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return detector.isTarget;
    }

    static class HttpDetector extends ClassVisitor {
        boolean isTarget = false;
        private String className;

        public HttpDetector() {
            super(Opcodes.ASM9);
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            this.className = name;
            super.visit(version, access, name, signature, superName, interfaces);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return null;

            if (("service".equals(name) || "doFilter".equals(name))
                    && descriptor.contains("javax/servlet/http/HttpServletRequest")) {
                isTarget = true;
            }
            if ("org/springframework/web/servlet/DispatcherServlet".equals(className)
                    && "doDispatch".equals(name)
                    && "(Ljavax/servlet/http/HttpServletRequest;Ljavax/servlet/http/HttpServletResponse;)V".equals(descriptor)) {
                isTarget = true;
            }
            return null;
        }
    }

    public static byte[] transform(byte[] originalBytes, ClassLoader loader) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new HttpClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class HttpClassVisitor extends ClassVisitor {

        private String className;

        public HttpClassVisitor(int api, ClassVisitor classVisitor) {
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

            if ((access & Opcodes.ACC_ABSTRACT) != 0) return mv;

            if (("service".equals(name) || "doFilter".equals(name))
                    && descriptor.contains("javax/servlet/http/HttpServletRequest")) {
                System.out.println("[IAST Agent] 找到Http目标方法: " + name + descriptor);
                return new ServiceMethodVisitor(api, mv, false);
            }

            if ("org/springframework/web/servlet/DispatcherServlet".equals(className)
                    && "doDispatch".equals(name)
                    && "(Ljavax/servlet/http/HttpServletRequest;Ljavax/servlet/http/HttpServletResponse;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Http目标方法: doDispatch" + descriptor);
                return new ServiceMethodVisitor(api, mv, true);
            }
            return mv;
        }
    }

    static class ServiceMethodVisitor extends MethodVisitor {

        private final boolean includeAthrow;

        public ServiceMethodVisitor(int api, MethodVisitor methodVisitor, boolean includeAthrow) {
            super(api, methodVisitor);
            this.includeAthrow = includeAthrow;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitVarInsn(Opcodes.ALOAD, 2);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onServiceEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN || (includeAthrow && opcode == Opcodes.ATHROW)) {
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onServiceExit",
                        "()V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
