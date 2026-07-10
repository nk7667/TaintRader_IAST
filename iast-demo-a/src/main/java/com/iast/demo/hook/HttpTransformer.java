package com.iast.demo.hook;

import org.objectweb.asm.*;

import java.util.HashSet;
import java.util.Set;

/**
 * Http Transformer —— 在 Servlet.service() / Filter.doFilter() 入口+出口注入回调
 *
 * 匹配方式：解析字节码，检查类中是否有含 HttpServletRequest 参数的 service/doFilter 方法
 * 不硬编码类名——任何实现 Servlet/Filter 接口的类都会被匹配
 */
public class HttpTransformer {

    private static final String HANDLER_CLASS = "com/iast/demo/handler/HttpHandler";

    /** 已检测过的类，避免重复解析字节码 */
    private static final Set<String> checkedClasses = new HashSet<>();

    /** 已确认是 Http 目标的类 */
    private static final Set<String> targetClasses = new HashSet<>();

    /**
     * 判断类是否是 Http 插桩目标
     * 通过解析字节码检查类中是否含 service/doFilter 方法且描述符含 HttpServletRequest
     */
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

    /** 解析字节码，检查类中是否有含 HttpServletRequest 参数的 service/doFilter 方法 */
    private static boolean checkClassForHttpMethods(byte[] classfileBuffer) {
        ClassReader cr = new ClassReader(classfileBuffer);
        HttpDetector detector = new HttpDetector();
        cr.accept(detector, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return detector.isTarget;
    }

    /** 检测器：只检查方法签名，不修改字节码 */
    static class HttpDetector extends ClassVisitor {
        boolean isTarget = false;

        public HttpDetector() {
            super(Opcodes.ASM9);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            // 跳过接口和抽象方法
            if ((access & 0x400) != 0) return null;

            if (("service".equals(name) || "doFilter".equals(name))
                    && descriptor.contains("javax/servlet/http/HttpServletRequest")) {
                isTarget = true;
            }
            return null;
        }
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new HttpClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class HttpClassVisitor extends ClassVisitor {

        public HttpClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            if ((access & 0x400) != 0) return mv;  // 跳过抽象方法

            if (("service".equals(name) || "doFilter".equals(name))
                    && descriptor.contains("javax/servlet/http/HttpServletRequest")) {
                System.out.println("[IAST Agent] 找到Http目标方法: " + name + descriptor);
                return new ServiceMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class ServiceMethodVisitor extends MethodVisitor {

        public ServiceMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();
            // ALOAD 1: HttpServletRequest, ALOAD 2: HttpServletResponse
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitVarInsn(Opcodes.ALOAD, 2);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onServiceEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN || opcode == Opcodes.ATHROW) {
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onServiceExit",
                        "()V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
