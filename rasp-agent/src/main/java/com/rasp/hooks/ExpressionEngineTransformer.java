package com.rasp.hooks;

import org.objectweb.asm.*;

/**
 * Hook javax.script.AbstractScriptEngine.eval(String) 和 eval(Reader)，
 * 在脚本执行前检测是否包含 Runtime/exec/ProcessBuilder 等危险代码。
 *
 * 只做 MONITOR 不阻断，因为 eval 的正常业务场景很多。
 */
public class ExpressionEngineTransformer {

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_FRAMES);
        ClassVisitor cv = new ScriptEngineVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class ScriptEngineVisitor extends ClassVisitor {

        public ScriptEngineVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name,
                                         String descriptor, String signature,
                                         String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor,
                    signature, exceptions);
            if ("eval".equals(name)) {
                // eval(String script) 或 eval(Reader reader)
                if ("(Ljava/lang/String;)Ljava/lang/Object;".equals(descriptor)) {
                    System.out.println("[RASP Agent] 找到目标方法: eval(String)");
                    return new EvalMethodVisitor(api, mv, 1);
                }
                if ("(Ljava/io/Reader;)Ljava/lang/Object;".equals(descriptor)) {
                    System.out.println("[RASP Agent] 找到目标方法: eval(Reader)");
                    return new EvalMethodVisitor(api, mv, 1);
                }
            }
            return mv;
        }
    }

    static class EvalMethodVisitor extends MethodVisitor {

        private final int paramSlot;

        public EvalMethodVisitor(int api, MethodVisitor mv, int paramSlot) {
            super(api, mv);
            this.paramSlot = paramSlot;
        }

        @Override
        public void visitCode() {
            super.visitCode();

            // ALOAD paramSlot → 脚本内容
            mv.visitVarInsn(Opcodes.ALOAD, paramSlot);

            // checkExpression(String) → 可能抛 SecurityException
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    "com/rasp/RaspProtector", "checkExpression",
                    "(Ljava/lang/String;)V", false);
        }
    }
}