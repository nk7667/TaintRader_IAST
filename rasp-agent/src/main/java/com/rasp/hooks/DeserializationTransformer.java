package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * ASM Hook：双重拦截反序列化攻击。
 *
 * 拦截 1（resolveClass，更早）：
 *   ObjectInputStream.resolveClass(ObjectStreamClass) 在对象实例化之前被调用。
 *   取 ObjectStreamClass.getName() 查黑名单，命中则抛 SecurityException。
 *   对象还没构造就被拦截，构造函数里的恶意代码不会执行。
 *
 * 拦截 2（readObject，兜底）：
 *   在 readObject() 的 ARETURN 之前取返回值类型查黑名单。
 *   如果攻击链绕过了 resolveClass（如自定义 ObjectInputStream 覆盖了该方法），
 *   这里做最后一道防线。
 */
public class DeserializationTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ReadObjectVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ReadObjectVisitor extends ClassVisitor {

        public ReadObjectVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            if ("readObject".equals(name) && "()Ljava/lang/Object;".equals(descriptor)) {
                System.out.println("[RASP Agent] 找到目标方法: readObject()Ljava/lang/Object;");
                return new ReadObjectMethodVisitor(api, mv);
            }
            if ("resolveClass".equals(name)
                    && "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;".equals(descriptor)) {
                System.out.println("[RASP Agent] 找到目标方法: resolveClass(ObjectStreamClass)");
                return new ResolveClassMethodVisitor(api, mv);
            }
            return mv;
        }
    }

    static class ReadObjectMethodVisitor extends MethodVisitor {

        public ReadObjectMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            // 在 ARETURN 之前注入检测代码（兜底拦截）
            if (opcode == Opcodes.ARETURN) {
                // DUP → 复制返回值。栈: [result] → [result, result]
                mv.visitInsn(Opcodes.DUP);

                // getClass() → 栈: [result, result] → [result, Class]
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Object", "getClass",
                        "()Ljava/lang/Class;", false);

                // getName() → 栈: [result, Class] → [result, String]
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Class", "getName",
                        "()Ljava/lang/String;", false);

                // checkDeserialization(String) → 可能抛 SecurityException
                // 栈: [result, String] → [result]
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        "com/rasp/RaspProtector", "checkDeserialization",
                        "(Ljava/lang/String;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * resolveClass 入口拦截：在对象实例化之前取类名检测。
     *
     * 注入点：visitCode()（方法入口）
     * 等价 Java：
     *   void resolveClass(ObjectStreamClass desc) {
     *       RaspProtector.checkDeserialization(desc.getName());
     *       // ... 原始逻辑
     *   }
     */
    static class ResolveClassMethodVisitor extends MethodVisitor {

        public ResolveClassMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // ALOAD 1 → 加载第一个参数 desc (slot 0=this, slot 1=desc)
            // 栈: [] → [ObjectStreamClass]
            mv.visitVarInsn(Opcodes.ALOAD, 1);

            // desc.getName() → 栈: [ObjectStreamClass] → [String]
            mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                    "java/io/ObjectStreamClass", "getName",
                    "()Ljava/lang/String;", false);

            // RaspProtector.checkDeserialization(String) → 可能抛 SecurityException
            // 栈: [String] → []
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/rasp/RaspProtector", "checkDeserialization",
                    "(Ljava/lang/String;)V", false);
        }
    }
}