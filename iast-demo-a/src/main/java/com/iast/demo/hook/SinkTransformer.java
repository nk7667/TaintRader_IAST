package com.iast.demo.hook;

import com.iast.demo.AgentConfig;
import org.objectweb.asm.*;

/**
 * Sink Transformer —— 在危险函数入口注入 SinkHandler 回调
 *
 * 支持的 Sink 类型：
 * - java.lang.Runtime.exec(String)        → 命令注入
 * - java.lang.ProcessBuilder.start()      → 命令注入
 * - java.sql.Statement.execute(String)    → SQL 注入
 * - java.sql.Statement.executeQuery(String) → SQL 注入
 * - java.sql.Statement.executeUpdate(String) → SQL 注入
 * - HttpURLConnection.connect()           → SSRF
 * - FileInputStream.<init>(String)        → Path Traversal
 *
 * Statement 是接口，不硬编码类名，而是检测类是否含 execute/executeQuery/executeUpdate 方法
 */
public class SinkTransformer {

    private static final String RUNTIME_CLASS = "java/lang/Runtime";
    private static final String PROCESS_BUILDER_CLASS = "java/lang/ProcessBuilder";
    private static final String FILE_INPUT_STREAM_CLASS = "java/io/FileInputStream";
    private static final String OBJECT_INPUT_STREAM_CLASS = "java/io/ObjectInputStream";
    private static final String HANDLER_CLASS = "com/iast/demo/handler/SinkHandler";

    public static boolean isTargetClass(String className) {
        return RUNTIME_CLASS.equals(className) || PROCESS_BUILDER_CLASS.equals(className)
                || FILE_INPUT_STREAM_CLASS.equals(className) || OBJECT_INPUT_STREAM_CLASS.equals(className);
    }

    /**
     * 检查是否为 HttpURLConnection 的具体子类
     * 排除抽象类 java/net/HttpURLConnection 本身
     */
    public static boolean isHttpUrlConnectionClass(String className, byte[] classfileBuffer) {
        if ("java/net/HttpURLConnection".equals(className)) return false;

        ClassReader cr = new ClassReader(classfileBuffer);
        if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
        if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

        // 仅检查直接父类是否为 java/net/HttpURLConnection
        return "java/net/HttpURLConnection".equals(cr.getSuperName());
    }

    /**
     * 检查是否为 Statement 实现类（含 executeQuery(String) 方法的具体类）
     * 排除 java/sql/Statement 接口本身
     */
    public static boolean isStatementClass(String className, byte[] classfileBuffer) {
        if (!AgentConfig.isFeatureEnabled("sql-sink")) return false;
        if (AgentConfig.isExcludedClass(className)) return false;
        // 排除接口和抽象类
        if ("java/sql/Statement".equals(className)) return false;
        if ("java/sql/PreparedStatement".equals(className)) return false;

        ClassReader cr = new ClassReader(classfileBuffer);
        // 检查是否为接口或抽象类
        if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
        if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

        final boolean[] found = {false};
        cr.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                                              String signature, String[] exceptions) {
                if ("executeQuery".equals(name)
                        && descriptor.startsWith("(Ljava/lang/String;)")) {
                    found[0] = true;
                }
                return null;
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return found[0];
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new SinkClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SinkClassVisitor extends ClassVisitor {

        public SinkClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            // Runtime.exec(String)
            if ("exec".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: " + name + descriptor);
                return new ExecMethodVisitor(api, mv);
            }

            // ProcessBuilder.start()
            if ("start".equals(name)
                    && "()Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: ProcessBuilder.start");
                return new ProcessBuilderStartMethodVisitor(api, mv);
            }

            // Statement.execute(String) —— 灵活匹配：方法名匹配 + 首参数是 String
            if ("execute".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;)")
                    && descriptor.endsWith(")Z")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.execute" + descriptor);
                return new StatementExecuteMethodVisitor(api, mv);
            }

            // Statement.executeQuery(String) —— 灵活匹配
            if ("executeQuery".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;)")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeQuery" + descriptor);
                return new StatementExecuteQueryMethodVisitor(api, mv);
            }

            // Statement.executeUpdate(String) —— 灵活匹配
            if ("executeUpdate".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;)")
                    && descriptor.endsWith(")I")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeUpdate" + descriptor);
                return new StatementExecuteUpdateMethodVisitor(api, mv);
            }

            // HttpURLConnection.connect() → SSRF
            if ("connect".equals(name) && "()V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: HttpURLConnection.connect");
                return new HttpUrlConnectMethodVisitor(api, mv);
            }

            // FileInputStream.<init>(String) → Path Traversal
            if ("<init>".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileInputStream.<init>(String)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }

            // ObjectInputStream.readObject() → Deserialization
            if ("readObject".equals(name) && "()Ljava/lang/Object;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: ObjectInputStream.readObject");
                return new ReadObjectMethodVisitor(api, mv);
            }

            // ObjectInputStream.resolveClass(ObjectStreamClass) → Deserialization 黑名单
            if ("resolveClass".equals(name)
                    && "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: ObjectInputStream.resolveClass");
                return new ResolveClassMethodVisitor(api, mv);
            }

            return mv;
        }
    }

    // ========================= 具体方法插桩 =========================

    /** Runtime.exec(String) → SinkHandler.onExecEnter(command) */
    static class ExecMethodVisitor extends MethodVisitor {
        public ExecMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onExecEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }

    /** ProcessBuilder.start() → SinkHandler.onProcessBuilderStartEnter(this) */
    static class ProcessBuilderStartMethodVisitor extends MethodVisitor {
        public ProcessBuilderStartMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onProcessBuilderStartEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }

    /** Statement.execute(String) → SinkHandler.onStatementExecuteEnter(this, sql) */
    static class StatementExecuteMethodVisitor extends MethodVisitor {
        public StatementExecuteMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // sql
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onStatementExecuteEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** Statement.executeQuery(String) → SinkHandler.onStatementExecuteQueryEnter(this, sql) */
    static class StatementExecuteQueryMethodVisitor extends MethodVisitor {
        public StatementExecuteQueryMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // sql
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onStatementExecuteQueryEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** Statement.executeUpdate(String) → SinkHandler.onStatementExecuteUpdateEnter(this, sql) */
    static class StatementExecuteUpdateMethodVisitor extends MethodVisitor {
        public StatementExecuteUpdateMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // sql
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onStatementExecuteUpdateEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** HttpURLConnection.connect() → SinkHandler.onHttpUrlConnectEnter(this) */
    static class HttpUrlConnectMethodVisitor extends MethodVisitor {
        public HttpUrlConnectMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (HttpURLConnection)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onHttpUrlConnectEnter", "(Ljava/lang/Object;)V", false);
        }
    }

    /** FileInputStream.<init>(String) → SinkHandler.onFileInputStreamCtorEnter(this, path) */
    static class FileInputStreamCtorMethodVisitor extends MethodVisitor {
        public FileInputStreamCtorMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (FileInputStream)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // path (String)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onFileInputStreamCtorEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** ObjectInputStream.readObject() → SinkHandler.onReadObjectEnter(this) */
    static class ReadObjectMethodVisitor extends MethodVisitor {
        public ReadObjectMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (ObjectInputStream)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onReadObjectEnter", "(Ljava/lang/Object;)V", false);
        }
    }

    /** ObjectInputStream.resolveClass(ObjectStreamClass) → SinkHandler.onResolveClassEnter(this, desc) */
    static class ResolveClassMethodVisitor extends MethodVisitor {
        public ResolveClassMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (ObjectInputStream)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // desc (ObjectStreamClass)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onResolveClassEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }
}
