package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * Hook java.lang.Class.forName(String)，
 * 检测动态加载黑名单类名，阻断利用 Class.forName 绕过反序列化防御的攻击。
 */
public class ClassLoaderTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ClassVisitorImpl(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ClassVisitorImpl extends ClassVisitor {

        public ClassVisitorImpl(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            // Class.forName(String className)
            if ("forName".equals(name) && "(Ljava/lang/String;)Ljava/lang/Class;".equals(descriptor)) {
                System.out.println("[RASP Agent] 找到目标方法: Class.forName(String)");
                return new ForNameMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class ForNameMethodVisitor extends MethodVisitor {

        public ForNameMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // ALOAD 0 → className 参数
            mv.visitVarInsn(Opcodes.ALOAD, 0);

            // checkClassLoading(String) → 可能抛 SecurityException
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/rasp/RaspProtector", "checkClassLoading",
                    "(Ljava/lang/String;)V", false);
        }
    }
}