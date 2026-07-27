package com.iast.demo.hook;

import com.iast.demo.AgentConfig;
import com.iast.demo.util.AgentEarlyLog;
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
 * - ObjectInputStream.readObject()        → 反序列化
 * - ObjectInputStream.resolveClass()      → 反序列化黑名单
 * - Files.newInputStream/readAllBytes/write → NIO Path Traversal
 * - SAXParser/DocumentBuilder/XMLReader.parse → XXE
 * - SpelExpressionParser.parseExpression → SpEL 注入
 */
public class SinkTransformer {

    private static final String RUNTIME_CLASS = "java/lang/Runtime";
    private static final String PROCESS_BUILDER_CLASS = "java/lang/ProcessBuilder";
    private static final String FILE_INPUT_STREAM_CLASS = "java/io/FileInputStream";
    private static final String OBJECT_INPUT_STREAM_CLASS = "java/io/ObjectInputStream";
    private static final String FILES_CLASS = "java/nio/file/Files";
    private static final String FILE_CLASS = "java/io/File";
    private static final String SPEL_PARSER_CLASS = "org/springframework/expression/spel/standard/SpelExpressionParser";
    private static final String JDBC_TEMPLATE_CLASS = "org/springframework/jdbc/core/JdbcTemplate";
    private static final String PRINT_WRITER_CLASS = "java/io/PrintWriter";
    private static final String JSP_WRITER_CLASS = "javax/servlet/jsp/JspWriter";
    private static final String FILE_OUTPUT_STREAM_CLASS = "java/io/FileOutputStream";
    private static final String FILE_READER_CLASS = "java/io/FileReader";
    private static final String FILE_WRITER_CLASS = "java/io/FileWriter";
    private static final String SCANNER_CLASS = "java/util/Scanner";
    private static final String INITIAL_DIR_CONTEXT_CLASS = "javax/naming/directory/InitialDirContext";
    private static final String INITIAL_CONTEXT_CLASS = "javax/naming/InitialContext";
    private static final String XPATH_CLASS = "javax/xml/xpath/XPath";
    private static final String XPATH_EXPRESSION_CLASS = "javax/xml/xpath/XPathExpression";
    private static final String HANDLER_CLASS = "com/iast/demo/handler/SinkHandler";

    public static boolean isTargetClass(String className) {
        return RUNTIME_CLASS.equals(className) || PROCESS_BUILDER_CLASS.equals(className)
                || FILE_CLASS.equals(className) || FILE_INPUT_STREAM_CLASS.equals(className)
                || FILE_OUTPUT_STREAM_CLASS.equals(className)
                || FILE_READER_CLASS.equals(className) || FILE_WRITER_CLASS.equals(className)
                || SCANNER_CLASS.equals(className)
                || OBJECT_INPUT_STREAM_CLASS.equals(className)
                || FILES_CLASS.equals(className) || SPEL_PARSER_CLASS.equals(className)
                || JDBC_TEMPLATE_CLASS.equals(className)
                || PRINT_WRITER_CLASS.equals(className)
                || INITIAL_DIR_CONTEXT_CLASS.equals(className)
                || INITIAL_CONTEXT_CLASS.equals(className);
    }

    /**
     * 检查是否为 HttpURLConnection 的具体子类
     * 排除抽象类 java/net/HttpURLConnection 本身
     *
     * 识别策略（三选一）：
     * 1. 直接父类为 java/net/HttpURLConnection
     * 2. 直接 implements java/net/HttpURLConnection 接口
     *    （覆盖 sun/net/www/protocol/http/HttpURLConnection 这种 JDK 内部实现）
     * 3. JDK 内部类名模式匹配后备
     */
    public static boolean isHttpUrlConnectionClass(String className, byte[] classfileBuffer) {
        if ("java/net/HttpURLConnection".equals(className)) return false;
        if ("java/net/URLConnection".equals(className)) return false;

        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

            // 1. 直接父类为 java/net/HttpURLConnection（旧逻辑，兼容旧版本）
            if ("java/net/HttpURLConnection".equals(cr.getSuperName())) return true;

            // 2. 直接 implements java/net/HttpURLConnection 接口
            //    （JDK 内部 sun/net/www/protocol/http/HttpURLConnection 通过此方式实现）
            String[] interfaces = cr.getInterfaces();
            if (interfaces != null) {
                for (String iface : interfaces) {
                    if ("java/net/HttpURLConnection".equals(iface)) return true;
                }
            }

            // 3. JDK 内部类名模式后备（兜底，避免漏报）
            if (className.startsWith("sun/net/www/protocol/http/HttpURLConnection")
                    || className.startsWith("sun/net/www/protocol/https/HttpURLConnection")) {
                return true;
            }

            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否实现了 java.sql.Statement（含 execute/executeQuery/executeUpdate 方法）
     */
    public static boolean isStatementClass(String className, byte[] classfileBuffer) {
        if ("java/sql/Statement".equals(className)) return false;

        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            int access = cr.getAccess();
            if ((access & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return false;

            final boolean[] found = {false};
            cr.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int acc, String name, String descriptor,
                                                  String signature, String[] exceptions) {
                    if (("execute".equals(name) || "executeQuery".equals(name) || "executeUpdate".equals(name))
                            && descriptor.startsWith("(Ljava/lang/String;)")) {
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

    /**
     * 检测类是否继承自 javax/xml/parsers/SAXParser
     */
    public static boolean isSaxParserClass(String className, byte[] classfileBuffer) {
        if ("javax/xml/parsers/SAXParser".equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;
            return "javax/xml/parsers/SAXParser".equals(cr.getSuperName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否继承自 javax/xml/parsers/DocumentBuilder
     */
    public static boolean isDocumentBuilderClass(String className, byte[] classfileBuffer) {
        if ("javax/xml/parsers/DocumentBuilder".equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;
            return "javax/xml/parsers/DocumentBuilder".equals(cr.getSuperName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否实现了 org/xml/sax/XMLReader 接口
     * 递归检查父类链的 interfaces（JDK 内部 XMLReader 实现通过继承间接实现接口）
     * 排除接口本身和抽象类
     */
    public static boolean isXmlReaderClass(String className, byte[] classfileBuffer) {
        if ("org/xml/sax/XMLReader".equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

            // 递归检查当前类和所有父类的 interfaces
            String currentClass = className;
            byte[] currentBytes = classfileBuffer;
            while (currentClass != null && !currentClass.equals("java/lang/Object")) {
                ClassReader currentReader = new ClassReader(currentBytes);
                String[] interfaces = currentReader.getInterfaces();
                if (interfaces != null) {
                    for (String iface : interfaces) {
                        if ("org/xml/sax/XMLReader".equals(iface)) {
                            return true;
                        }
                    }
                }
                // 移动到父类
                String superName = currentReader.getSuperName();
                if (superName == null || superName.equals("java/lang/Object")) break;
                // 对于父类，我们需要从 classfile 读取，但这里只有当前类的字节码
                // 使用类名模式匹配作为后备
                if (superName.startsWith("com/sun/org/apache/xerces/internal/parsers/")
                        || superName.startsWith("com/sun/xml/internal/")) {
                    return true;
                }
                currentClass = superName;
                // 无法读取父类字节码，退出循环
                break;
            }

            // 后备：已知的 XMLReader 实现类模式
            if (className.startsWith("com/sun/org/apache/xerces/internal/parsers/")
                    || className.startsWith("com/sun/xml/internal/")) {
                return true;
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否为 SpEL 表达式解析器（SpelExpressionParser 或其父类 TemplateAwareExpressionParser）
     * 确保双参数重载 parseExpression(String, ParserContext) 也能被插桩
     */
    public static boolean isSpelParserClass(String className, byte[] classfileBuffer) {
        if (SPEL_PARSER_CLASS.equals(className)) return true;
        // 检查是否继承自 SpelExpressionParser 的父类 TemplateAwareExpressionParser
        if ("org/springframework/expression/spel/standard/TemplateAwareExpressionParser".equals(className)) return true;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;
            // 检查父类链
            String superName = cr.getSuperName();
            return "org/springframework/expression/spel/standard/SpelExpressionParser".equals(superName)
                    || "org/springframework/expression/spel/standard/TemplateAwareExpressionParser".equals(superName);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否继承自 javax/servlet/jsp/JspWriter（抽象类）。
     * 运行时子类为 org.apache.jasper.runtime.JspWriterImpl，需动态识别具体实现类。
     * 排除 JspWriter 抽象类本身和接口/抽象类。
     */
    public static boolean isJspWriterClass(String className, byte[] classfileBuffer) {
        if (JSP_WRITER_CLASS.equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;
            return JSP_WRITER_CLASS.equals(cr.getSuperName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否继承自 java/io/PrintWriter。
     * Tomcat 的 CoyoteWriter 等子类会覆写 write/println 等方法，
     * 必须对子类也进行插桩才能捕获这些方法调用。
     * 排除 PrintWriter 类本身（已在 isTargetClass 中处理）。
     */
    public static boolean isPrintWriterClass(String className, byte[] classfileBuffer) {
        if (PRINT_WRITER_CLASS.equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;
            return PRINT_WRITER_CLASS.equals(cr.getSuperName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否实现了 javax.xml.xpath.XPath 接口（非抽象、非接口的具体实现类）。
     * 递归检查父类链的 interfaces。
     *
     * 同时检测 javax.xml.xpath.XPathExpression 实现类，因为 IastTransformer 通过本方法路由，
     * XPathExpression 实现类（如 com.sun.org.apache.xpath.internal.jaxp.XPathExpressionImpl）
     * 也需要被导向 SinkTransformer 处理。
     */
    public static boolean isXPathClass(String className, byte[] classfileBuffer) {
        if (XPATH_CLASS.equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

            // 检查直接实现的接口（XPath 或 XPathExpression）
            String[] interfaces = cr.getInterfaces();
            if (interfaces != null) {
                for (String iface : interfaces) {
                    if (XPATH_CLASS.equals(iface) || XPATH_EXPRESSION_CLASS.equals(iface)) return true;
                }
            }

            // 检查父类接口
            String superName = cr.getSuperName();
            if (superName != null && !"java/lang/Object".equals(superName)
                    && superName.startsWith("com/sun/org/apache/xpath/internal/")) {
                return true;
            }

            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 检测类是否实现了 javax.xml.xpath.XPathExpression 接口（非抽象、非接口的具体实现类）。
     * Benchmark 用例模式: xpath.compile(expression).evaluate(item, QName)
     * 实现类为 com.sun.org.apache.xpath.internal.jaxp.XPathExpressionImpl。
     */
    public static boolean isXPathExpressionClass(String className, byte[] classfileBuffer) {
        if (XPATH_EXPRESSION_CLASS.equals(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((cr.getAccess() & Opcodes.ACC_ABSTRACT) != 0) return false;

            String[] interfaces = cr.getInterfaces();
            if (interfaces != null) {
                for (String iface : interfaces) {
                    if (XPATH_EXPRESSION_CLASS.equals(iface)) return true;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        String className = cr.getClassName();
        if (JDBC_TEMPLATE_CLASS.equals(className)) {
            AgentEarlyLog.write("[IAST DEBUG] SinkTransformer.transform enter JdbcTemplate class=" + className);
            System.out.println("[IAST DEBUG] SinkTransformer.transform enter JdbcTemplate class=" + className);
        }
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new SinkClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static class SinkClassVisitor extends ClassVisitor {

        private String className;
        private String superName;
        private boolean hasParseExpressionSingle = false;
        private boolean hasParseExpressionDouble = false;
        private boolean isJspWriterImpl = false;

        public SinkClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            this.className = name;
            this.superName = superName;
            if (JSP_WRITER_CLASS.equals(superName)) {
                isJspWriterImpl = true;
            }
            if (JDBC_TEMPLATE_CLASS.equals(name)) {
                AgentEarlyLog.write("[IAST DEBUG] SinkClassVisitor.visit JdbcTemplate super=" + superName);
                System.out.println("[IAST DEBUG] SinkClassVisitor.visit JdbcTemplate super=" + superName);
            }
            super.visit(version, access, name, signature, superName, interfaces);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                          String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

            // 追踪 SpelExpressionParser 是否自己声明了 parseExpression
            if ("parseExpression".equals(name)) {
                if ("(Ljava/lang/String;)Lorg/springframework/expression/Expression;".equals(descriptor)) {
                    hasParseExpressionSingle = true;
                }
                if ("(Ljava/lang/String;Lorg/springframework/expression/ParserContext;)Lorg/springframework/expression/Expression;".equals(descriptor)) {
                    hasParseExpressionDouble = true;
                }
            }

            // Runtime.exec(String)
            if ("exec".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: " + name + descriptor);
                return new ExecMethodVisitor(api, mv);
            }

            // Runtime.exec(String, String[]) / exec(String, String[], File)
            if ("exec".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;[Ljava/lang/String;")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: exec(String, String[], ...)" + descriptor);
                return new ExecStringEnvMethodVisitor(api, mv);
            }

            // Runtime.exec(String[], String[]) / exec(String[], String[], File)
            if ("exec".equals(name)
                    && descriptor.startsWith("([Ljava/lang/String;")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: exec(String[], ...)" + descriptor);
                return new ExecArrayMethodVisitor(api, mv);
            }

            // ProcessBuilder.start()
            if ("start".equals(name)
                    && "()Ljava/lang/Process;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: ProcessBuilder.start");
                return new ProcessBuilderStartMethodVisitor(api, mv);
            }

            // Statement.execute(String) and overloads (String,int) / (String,int[]) / (String,String[])
            if ("execute".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;")
                    && descriptor.endsWith(")Z")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.execute" + descriptor);
                return new StatementExecuteMethodVisitor(api, mv);
            }

            // Statement.executeQuery(String)
            if ("executeQuery".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;)")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeQuery" + descriptor);
                return new StatementExecuteQueryMethodVisitor(api, mv);
            }

            // Statement.executeUpdate(String) and overloads (String,int) / (String,int[]) / (String,String[])
            if ("executeUpdate".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;")
                    && descriptor.endsWith(")I")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeUpdate" + descriptor);
                return new StatementExecuteUpdateMethodVisitor(api, mv);
            }

            // PreparedStatement / CallableStatement 无参 execute*
            if ("execute".equals(name) && "()Z".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.execute()");
                return new StatementExecuteNoArgMethodVisitor(api, mv, "onStatementExecuteNoArgEnter");
            }
            if ("executeQuery".equals(name) && "()Ljava/sql/ResultSet;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeQuery()");
                return new StatementExecuteNoArgMethodVisitor(api, mv, "onStatementExecuteQueryNoArgEnter");
            }
            if ("executeUpdate".equals(name) && "()I".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeUpdate()");
                return new StatementExecuteNoArgMethodVisitor(api, mv, "onStatementExecuteUpdateNoArgEnter");
            }

            // Statement.addBatch(String) → SQL Injection (batch 模式，暂存污点 SQL)
            if ("addBatch".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.addBatch(String)");
                return new StatementAddBatchMethodVisitor(api, mv);
            }

            // Statement.executeBatch() / PreparedStatement.executeBatch() → SQL Injection (检查累积污点)
            if ("executeBatch".equals(name) && "()[I".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Statement.executeBatch()");
                return new StatementExecuteBatchMethodVisitor(api, mv);
            }

            // PreparedStatement.addBatch() (无参) → 标记 PS 即将 batch 执行
            if ("addBatch".equals(name) && "()V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: PreparedStatement.addBatch()");
                return new PreparedStatementAddBatchMethodVisitor(api, mv);
            }

            // File.exists() → Path Traversal
            if (FILE_CLASS.equals(className) && "exists".equals(name) && "()Z".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: File.exists");
                return new FileExistsMethodVisitor(api, mv);
            }

            // File.<init>(File, String) → Path Traversal
            // 参数布局: slot 0=this, slot 1=parent File, slot 2=child String（污点来源）
            if (FILE_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/io/File;Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: File.<init>(File, String)");
                return new FileCtorFileStringMethodVisitor(api, mv);
            }

            // File.<init>(String, String) → Path Traversal
            // 参数布局: slot 0=this, slot 1=parent String, slot 2=child String（污点来源）
            // 与 File.<init>(File, String) 布局一致，复用 FileCtorFileStringMethodVisitor
            if (FILE_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: File.<init>(String, String)");
                return new FileCtorFileStringMethodVisitor(api, mv);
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

            // FileInputStream.<init>(File) → Path Traversal
            if ("<init>".equals(name) && "(Ljava/io/File;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileInputStream.<init>(File)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }

            // ========== PT Sink: FileOutputStream ==========
            // FileOutputStream.<init>(String) → Path Traversal
            if (FILE_OUTPUT_STREAM_CLASS.equals(className) && "<init>".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;") && descriptor.endsWith(")V")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileOutputStream.<init>(String, ...)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }
            // FileOutputStream.<init>(File) → Path Traversal
            if (FILE_OUTPUT_STREAM_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/io/File;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileOutputStream.<init>(File)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }

            // ========== PT Sink: FileReader ==========
            // FileReader.<init>(String) → Path Traversal
            if (FILE_READER_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileReader.<init>(String)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }
            // FileReader.<init>(File) → Path Traversal
            if (FILE_READER_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/io/File;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileReader.<init>(File)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }

            // ========== PT Sink: FileWriter ==========
            // FileWriter.<init>(String) / FileWriter.<init>(String, boolean) → Path Traversal
            if (FILE_WRITER_CLASS.equals(className) && "<init>".equals(name)
                    && descriptor.startsWith("(Ljava/lang/String;") && descriptor.endsWith(")V")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileWriter.<init>(String, ...)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }
            // FileWriter.<init>(File) / FileWriter.<init>(File, boolean) → Path Traversal
            if (FILE_WRITER_CLASS.equals(className) && "<init>".equals(name)
                    && descriptor.startsWith("(Ljava/io/File;") && descriptor.endsWith(")V")) {
                System.out.println("[IAST Agent] 找到Sink目标方法: FileWriter.<init>(File, ...)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }

            // ========== PT Sink: Scanner ==========
            // Scanner.<init>(File) → Path Traversal
            if (SCANNER_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/io/File;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Scanner.<init>(File)");
                return new FileInputStreamCtorMethodVisitor(api, mv);
            }
            // Scanner.<init>(String) — 注意: Scanner(String) 用字符串作为文件路径（少见），但覆盖此模式
            if (SCANNER_CLASS.equals(className) && "<init>".equals(name)
                    && "(Ljava/lang/String;)V".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Scanner.<init>(String)");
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

            // ========== NIO Files Sink ==========

            // Files.newInputStream(Path, OpenOption[]) → NIO PathTraversal
            if (FILES_CLASS.equals(className)
                    && "newInputStream".equals(name)
                    && "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Files.newInputStream");
                return new NioPathTraversalMethodVisitor(api, mv, "Files.newInputStream");
            }

            // Files.readAllBytes(Path) → NIO PathTraversal
            if (FILES_CLASS.equals(className)
                    && "readAllBytes".equals(name)
                    && "(Ljava/nio/file/Path;)[B".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Files.readAllBytes");
                return new NioPathTraversalMethodVisitor(api, mv, "Files.readAllBytes");
            }

            // Files.write(Path, byte[], OpenOption[]) → NIO PathTraversal (文件写入)
            if (FILES_CLASS.equals(className)
                    && "write".equals(name)
                    && "(Ljava/nio/file/Path;[BLjava/nio/file/OpenOption;)Ljava/nio/file/Path;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: Files.write");
                return new NioPathTraversalMethodVisitor(api, mv, "Files.write");
            }

            // ========== XXE Sink ==========

            // SAXParser.parse / DocumentBuilder.parse → XXE（使用真实签名匹配）
            // SAXParser 的 parse 方法返回 void
            if ("parse".equals(name)
                    && ("(Ljava/io/InputStream;Lorg/xml/sax/helpers/DefaultHandler;)V".equals(descriptor)
                    || "(Lorg/xml/sax/InputSource;Lorg/xml/sax/helpers/DefaultHandler;)V".equals(descriptor)
                    || "(Ljava/io/InputStream;Lorg/xml/sax/Handler;)V".equals(descriptor)
                    || "(Lorg/xml/sax/InputSource;Lorg/xml/sax/Handler;)V".equals(descriptor))) {
                if ("javax/xml/parsers/SAXParser".equals(superName)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: " + className + ".parse (SAXParser)");
                    return new XxeParseMethodVisitor(api, mv, "SAXParser.parse");
                }
            }

            // DocumentBuilder 的 parse 方法返回 Document
            if ("parse".equals(name)
                    && ("(Ljava/io/InputStream;)Lorg/w3c/dom/Document;".equals(descriptor)
                    || "(Lorg/xml/sax/InputSource;)Lorg/w3c/dom/Document;".equals(descriptor))) {
                if ("javax/xml/parsers/DocumentBuilder".equals(superName)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: " + className + ".parse (DocumentBuilder)");
                    return new XxeParseMethodVisitor(api, mv, "DocumentBuilder.parse");
                }
            }

            // XMLReader.parse(InputSource) / XMLReader.parse(String) → XXE
            if ("parse".equals(name)
                    && ("(Lorg/xml/sax/InputSource;)V".equals(descriptor)
                    || "(Ljava/lang/String;)V".equals(descriptor))) {
                // 检查当前类是否实现了 XMLReader 接口
                if (isXmlReaderImplementation()) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: " + className + ".parse (XMLReader)");
                    return new XxeParseMethodVisitor(api, mv, "XMLReader.parse");
                }
            }

            // ========== SpEL Sink ==========

            // SpelExpressionParser.parseExpression(String) → SpEL Injection
            if ("parseExpression".equals(name)
                    && "(Ljava/lang/String;)Lorg/springframework/expression/Expression;".equals(descriptor)) {
                if (SPEL_PARSER_CLASS.equals(className) || "org/springframework/expression/spel/standard/TemplateAwareExpressionParser".equals(className)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: parseExpression(String)");
                    return new SpelParseMethodVisitor(api, mv);
                }
            }

            // SpelExpressionParser.parseExpression(String, ParserContext) → SpEL Injection (双参数重载)
            if ("parseExpression".equals(name)
                    && "(Ljava/lang/String;Lorg/springframework/expression/ParserContext;)Lorg/springframework/expression/Expression;".equals(descriptor)) {
                if (SPEL_PARSER_CLASS.equals(className) || "org/springframework/expression/spel/standard/TemplateAwareExpressionParser".equals(className)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: parseExpression(String, ParserContext)");
                    return new SpelParseMethodVisitor(api, mv);
                }
            }

            if (JDBC_TEMPLATE_CLASS.equals(className)) {
                if ("queryForObject".equals(name) || "queryForRowSet".equals(name)) {
                    AgentEarlyLog.write("[IAST DEBUG] SinkClassVisitor sees JdbcTemplate method: " + name + descriptor);
                    System.out.println("[IAST DEBUG] SinkClassVisitor sees JdbcTemplate method: " + name + descriptor);
                }
                // Log ALL methods of JdbcTemplate for debugging
                AgentEarlyLog.write("[IAST DEBUG] SinkClassVisitor.visitMethod JdbcTemplate: " + name + descriptor);

                if ("query".equals(name)
                        && "(Ljava/lang/String;Lorg/springframework/jdbc/core/RowMapper;)Ljava/util/List;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.query(String, RowMapper)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryEnter");
                }
                if ("queryForMap".equals(name)
                        && "(Ljava/lang/String;)Ljava/util/Map;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.queryForMap(String)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryForMapEnter");
                }
                if ("queryForObject".equals(name)
                        && "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.queryForObject(String, Class)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryForObjectEnter");
                }
                if ("queryForRowSet".equals(name)
                        && "(Ljava/lang/String;)Lorg/springframework/jdbc/support/rowset/SqlRowSet;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.queryForRowSet(String)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryForRowSetEnter");
                }
                if ("execute".equals(name)
                        && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.execute(String)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateExecuteEnter");
                }
                // batchUpdate(String) / batchUpdate(String, BatchPreparedStatementSetter) 等
                if ("batchUpdate".equals(name)
                        && descriptor.startsWith("(Ljava/lang/String;")
                        && descriptor.endsWith(")[I")) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.batchUpdate" + descriptor);
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateExecuteEnter");
                }
                // update(String) / update(String, Object[]) 等
                if ("update".equals(name)
                        && descriptor.startsWith("(Ljava/lang/String;")
                        && descriptor.endsWith(")I")) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.update" + descriptor);
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateExecuteEnter");
                }
                // queryForList(String) / queryForList(String, Class) 等
                if ("queryForList".equals(name)
                        && descriptor.startsWith("(Ljava/lang/String;")
                        && descriptor.endsWith(")Ljava/util/List;")) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.queryForList" + descriptor);
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryForMapEnter");
                }
                // queryForObject(String, Object[], Class) — 3 参数重载
                if ("queryForObject".equals(name)
                        && "(Ljava/lang/String;[Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JdbcTemplate.queryForObject(String, Object[], Class)");
                    return new JdbcTemplateSqlMethodVisitor(api, mv, "onJdbcTemplateQueryForObjectEnter");
                }
            }

            // XSS Sink: PrintWriter.print/write/println/format/printf
            if (PRINT_WRITER_CLASS.equals(className) || PRINT_WRITER_CLASS.equals(superName)) {
                if ("print".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.print(String)");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterPrintEnter");
                }
                if ("write".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.write(String)");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterPrintEnter");
                }
                if ("println".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.println(String)");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterPrintEnter");
                }
                if ("write".equals(name) && "(Ljava/lang/String;II)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.write(String, int, int)");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterPrintEnter");
                }
                if ("format".equals(name) && "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.format(String, Object[])");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterFormatEnter");
                }
                if ("format".equals(name) && "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.format(Locale, String, Object[])");
                    return new XssFormatLocaleMethodVisitor(api, mv);
                }
                if ("printf".equals(name) && "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.printf(String, Object[])");
                    return new XssPrintMethodVisitor(api, mv, "onPrintWriterFormatEnter");
                }
                if ("printf".equals(name) && "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/io/PrintWriter;".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.printf(Locale, String, Object[])");
                    return new XssFormatLocaleMethodVisitor(api, mv);
                }
            }

            // XSS Sink: PrintWriter.print/write/println(char[]) → onPrintWriterCharArrayEnter
            if (PRINT_WRITER_CLASS.equals(className) || PRINT_WRITER_CLASS.equals(superName)) {
                if ("print".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.print(char[])");
                    return new XssCharArrayMethodVisitor(api, mv, "onPrintWriterCharArrayEnter");
                }
                if ("write".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.write(char[])");
                    return new XssCharArrayMethodVisitor(api, mv, "onPrintWriterCharArrayEnter");
                }
                if ("write".equals(name) && "([CII)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.write(char[], int, int)");
                    return new XssCharArrayMethodVisitor(api, mv, "onPrintWriterCharArrayEnter");
                }
                if ("println".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: PrintWriter.println(char[])");
                    return new XssCharArrayMethodVisitor(api, mv, "onPrintWriterCharArrayEnter");
                }
            }

            // XSS Sink: JspWriterImpl.print(String) / write(String) → onJspWriterPrintEnter
            if (isJspWriterImpl) {
                if ("print".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.print(String) @ " + className);
                    return new XssPrintMethodVisitor(api, mv, "onJspWriterPrintEnter");
                }
                if ("write".equals(name) && "(Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.write(String) @ " + className);
                    return new XssPrintMethodVisitor(api, mv, "onJspWriterPrintEnter");
                }
                if ("print".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.print(char[]) @ " + className);
                    return new XssCharArrayMethodVisitor(api, mv, "onJspWriterCharArrayEnter");
                }
                if ("write".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.write(char[]) @ " + className);
                    return new XssCharArrayMethodVisitor(api, mv, "onJspWriterCharArrayEnter");
                }
                if ("write".equals(name) && "([CII)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.write(char[], int, int) @ " + className);
                    return new XssCharArrayMethodVisitor(api, mv, "onJspWriterCharArrayEnter");
                }
                if ("println".equals(name) && "([C)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Sink目标方法: JspWriter.println(char[]) @ " + className);
                    return new XssCharArrayMethodVisitor(api, mv, "onJspWriterCharArrayEnter");
                }
            }

            // ========== LDAP Injection Sink ==========

            // InitialDirContext.search(String, String, SearchControls)
            if (INITIAL_DIR_CONTEXT_CLASS.equals(className)
                    && "search".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/String;Ljavax/naming/directory/SearchControls;)Ljavax/naming/NamingEnumeration;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: InitialDirContext.search(String, String, SearchControls)");
                return new LdapSearchMethodVisitor(api, mv);
            }

            // InitialDirContext.search(String, String, Object[], SearchControls)
            if (INITIAL_DIR_CONTEXT_CLASS.equals(className)
                    && "search".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;Ljavax/naming/directory/SearchControls;)Ljavax/naming/NamingEnumeration;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: InitialDirContext.search(String, String, Object[], SearchControls)");
                return new LdapSearchMethodVisitor(api, mv);
            }

            // InitialContext.lookup(String) → LDAP Injection
            if (INITIAL_CONTEXT_CLASS.equals(className)
                    && "lookup".equals(name)
                    && "(Ljava/lang/String;)Ljava/lang/Object;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: InitialContext.lookup(String)");
                return new LdapLookupMethodVisitor(api, mv);
            }

            // ========== XPath Injection Sink ==========

            // XPath.evaluate(String, Object)
            if ("evaluate".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: XPath.evaluate(String, Object) @ " + className);
                return new XPathEvaluateMethodVisitor(api, mv);
            }

            // XPath.evaluate(String, InputSource)
            if ("evaluate".equals(name)
                    && "(Ljava/lang/String;Lorg/xml/sax/InputSource;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: XPath.evaluate(String, InputSource) @ " + className);
                return new XPathEvaluateMethodVisitor(api, mv);
            }

            // XPath.evaluate(String, Object, QName)
            if ("evaluate".equals(name)
                    && "(Ljava/lang/String;Ljava/lang/Object;Ljavax/xml/namespace/QName;)Ljava/lang/Object;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: XPath.evaluate(String, Object, QName) @ " + className);
                return new XPathEvaluateMethodVisitor(api, mv);
            }

            // ========== XPathExpression.evaluate Sink ==========
            // Benchmark 模式: xpath.compile(expression).evaluate(item, QName)
            // XPathExpression.evaluate(Object, QName) → String
            // 注意：XPathExpression.evaluate 的 taint 在 this（XPathExpression 对象）上，
            // 不在 arg1（item/XML文档）上，因此必须使用 onXPathExpressionEvaluateEnter
            if ("evaluate".equals(name)
                    && "(Ljava/lang/Object;Ljavax/xml/namespace/QName;)Ljava/lang/String;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: XPathExpression.evaluate(Object, QName)→String @ " + className);
                return new XPathExpressionEvaluateMethodVisitor(api, mv);
            }

            // XPathExpression.evaluate(Object, QName) → Object
            if ("evaluate".equals(name)
                    && "(Ljava/lang/Object;Ljavax/xml/namespace/QName;)Ljava/lang/Object;".equals(descriptor)) {
                System.out.println("[IAST Agent] 找到Sink目标方法: XPathExpression.evaluate(Object, QName)→Object @ " + className);
                return new XPathExpressionEvaluateMethodVisitor(api, mv);
            }

            return mv;
        }

        @Override
        public void visitEnd() {
            if (SPEL_PARSER_CLASS.equals(className)) {
                if (!hasParseExpressionSingle) {
                    injectSpelBridgeMethod("(Ljava/lang/String;)Lorg/springframework/expression/Expression;", false);
                }
                if (!hasParseExpressionDouble) {
                    injectSpelBridgeMethod("(Ljava/lang/String;Lorg/springframework/expression/ParserContext;)Lorg/springframework/expression/Expression;", true);
                }
            }
            super.visitEnd();
        }

        private void injectSpelBridgeMethod(String descriptor, boolean withParserContext) {
            System.out.println("[IAST Agent] 为 SpelExpressionParser 注入桥接方法: parseExpression" + descriptor);
            MethodVisitor bridge = cv.visitMethod(Opcodes.ACC_PUBLIC, "parseExpression", descriptor, null, null);
            bridge.visitCode();
            bridge.visitVarInsn(Opcodes.ALOAD, 0);
            bridge.visitVarInsn(Opcodes.ALOAD, 1);
            bridge.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onSpelParseEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
            bridge.visitVarInsn(Opcodes.ALOAD, 0);
            bridge.visitVarInsn(Opcodes.ALOAD, 1);
            if (withParserContext) {
                bridge.visitVarInsn(Opcodes.ALOAD, 2);
            }
            bridge.visitMethodInsn(Opcodes.INVOKESPECIAL,
                    "org/springframework/expression/common/TemplateAwareExpressionParser",
                    "parseExpression",
                    descriptor,
                    false);
            bridge.visitInsn(Opcodes.ARETURN);
            bridge.visitMaxs(withParserContext ? 3 : 2, withParserContext ? 3 : 2);
            bridge.visitEnd();
        }

        /**
         * 检查当前类是否实现了 XMLReader 接口（需要从 classfile 判断）
         * 这里用类名近似判断：com/sun/org/apache/xerces/internal/parsers/ 等常见实现
         */
        private boolean isXmlReaderImplementation() {
            // 已知的 XMLReader 实现类模式
            if (className != null && className.contains("XMLReader")) return true;
            if (className != null && className.contains("SAXParser")) return true; // SAXParser 实现了 XMLReader
            // 常见的 JDK 内部 XMLReader 实现
            if (className != null && (className.startsWith("com/sun/org/apache/xerces/internal/parsers/")
                    || className.startsWith("com/sun/xml/internal/"))) return true;
            return false;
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

    /** Runtime.exec(String, String[], ...) → SinkHandler.onExecStringEnvEnter(cmd, envArray) */
    static class ExecStringEnvMethodVisitor extends MethodVisitor {
        public ExecStringEnvMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // cmd (String)
            mv.visitVarInsn(Opcodes.ALOAD, 2);  // envArray (String[])
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onExecStringEnvEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** Runtime.exec(String[], ...) → SinkHandler.onExecArrayEnter(cmdArray, envArray) */
    static class ExecArrayMethodVisitor extends MethodVisitor {
        public ExecArrayMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // cmdArray
            mv.visitVarInsn(Opcodes.ALOAD, 2);  // envArray (may be null)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onExecArrayEnter",
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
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

    static class StatementExecuteNoArgMethodVisitor extends MethodVisitor {
        private final String handlerMethod;
        public StatementExecuteNoArgMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, handlerMethod,
                    "(Ljava/lang/Object;)V", false);
        }
    }

    static class FileExistsMethodVisitor extends MethodVisitor {
        public FileExistsMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, "onFileExistsEnter",
                    "(Ljava/lang/Object;)V", false);
        }
    }

    /** File.<init>(File, String) → SinkHandler.onFileInputStreamCtorEnter(this, child) */
    static class FileCtorFileStringMethodVisitor extends MethodVisitor {
        public FileCtorFileStringMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (File)
            mv.visitVarInsn(Opcodes.ALOAD, 2);  // child (String) — slot 2 (0=this, 1=parent File, 2=child String)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onFileInputStreamCtorEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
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

    /** Files.newInputStream/readAllBytes/write → SinkHandler.onNioPathTraversalEnter(path, path, methodName) */
    static class NioPathTraversalMethodVisitor extends MethodVisitor {
        private final String methodName;
        public NioPathTraversalMethodVisitor(int api, MethodVisitor mv, String methodName) {
            super(api, mv);
            this.methodName = methodName;
        }
        @Override
        public void visitCode() {
            super.visitCode();
            // static方法：ALOAD 0 = Path参数
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // path
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // path (占位)
            mv.visitLdcInsn(methodName);         // 实际的 Sink 方法名
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onNioPathTraversalEnter", "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V", false);
        }
    }

    /** SAXParser/DocumentBuilder/XMLReader parse → SinkHandler.onXxeParseEnter(this, input, sinkName) */
    static class XxeParseMethodVisitor extends MethodVisitor {
        private final String sinkName;
        public XxeParseMethodVisitor(int api, MethodVisitor mv, String sinkName) {
            super(api, mv);
            this.sinkName = sinkName;
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (parser)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // input (InputStream/InputSource/String)
            mv.visitLdcInsn(sinkName);           // "SAXParser.parse" / "DocumentBuilder.parse" / "XMLReader.parse"
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onXxeParseEnter", "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V", false);
        }
    }

    /** SpelExpressionParser.parseExpression → SinkHandler.onSpelParseEnter(this, expression) */
    static class SpelParseMethodVisitor extends MethodVisitor {
        public SpelParseMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (parser)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // expression (String)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onSpelParseEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    static class JdbcTemplateSqlMethodVisitor extends MethodVisitor {
        private final String handlerMethod;

        public JdbcTemplateSqlMethodVisitor(int api, MethodVisitor mv, String handlerMethod) {
            super(api, mv);
            this.handlerMethod = handlerMethod;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                    HANDLER_CLASS, handlerMethod,
                    "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** XSS Sink: PrintWriter.print/write/println/format/printf(String, ...) → handler(writer, content) */
    static class XssPrintMethodVisitor extends MethodVisitor {
        private final String handlerMethod;

        public XssPrintMethodVisitor(int api, MethodVisitor mv, String handlerMethod) {
            super(api, mv);
            this.handlerMethod = handlerMethod;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (writer)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // content (String) — arg at index 1
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, handlerMethod, "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** XSS Sink: PrintWriter.format/printf(Locale, String, Object[]) → handler(writer, format) */
    static class XssFormatLocaleMethodVisitor extends MethodVisitor {
        public XssFormatLocaleMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (writer)
            mv.visitVarInsn(Opcodes.ALOAD, 2);  // format (String) — arg at index 2 (0=this, 1=Locale)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onPrintWriterFormatLocaleEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** XSS Sink: PrintWriter.print/write/println(char[]) → handler(writer, charArray) */
    static class XssCharArrayMethodVisitor extends MethodVisitor {
        private final String handlerMethod;

        public XssCharArrayMethodVisitor(int api, MethodVisitor mv, String handlerMethod) {
            super(api, mv);
            this.handlerMethod = handlerMethod;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (writer)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // char[] — arg at index 1
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, handlerMethod, "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** Statement.addBatch(String) → SinkHandler.onStatementAddBatchEnter(this, sql) */
    static class StatementAddBatchMethodVisitor extends MethodVisitor {
        public StatementAddBatchMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (Statement)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // sql (String)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onStatementAddBatchEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** Statement.executeBatch() → SinkHandler.onStatementExecuteBatchEnter(this) */
    static class StatementExecuteBatchMethodVisitor extends MethodVisitor {
        public StatementExecuteBatchMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (Statement)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onStatementExecuteBatchEnter", "(Ljava/lang/Object;)V", false);
        }
    }

    /** PreparedStatement.addBatch() → SinkHandler.onPreparedStatementAddBatchEnter(this) */
    static class PreparedStatementAddBatchMethodVisitor extends MethodVisitor {
        public PreparedStatementAddBatchMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (PreparedStatement)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onPreparedStatementAddBatchEnter", "(Ljava/lang/Object;)V", false);
        }
    }

    // ========================= LDAP Injection Sink Visitors =========================

    /** InitialDirContext.search(String, String, ...) → SinkHandler.onLdapSearchEnter(this, filter) */
    static class LdapSearchMethodVisitor extends MethodVisitor {
        public LdapSearchMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (InitialDirContext)
            mv.visitVarInsn(Opcodes.ALOAD, 2);  // filter (String) — index 2 (0=this, 1=name, 2=filter)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onLdapSearchEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /** InitialContext.lookup(String) → SinkHandler.onLdapLookupEnter(this, name) */
    static class LdapLookupMethodVisitor extends MethodVisitor {
        public LdapLookupMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (InitialContext)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // name (String) — index 1 (0=this, 1=name)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onLdapLookupEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    // ========================= XPath Injection Sink Visitor =========================

    /** XPath.evaluate(String, ...) → SinkHandler.onXPathEvaluateEnter(this, expression) */
    static class XPathEvaluateMethodVisitor extends MethodVisitor {
        public XPathEvaluateMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (XPath)
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // expression (String) — index 1 (0=this, 1=expression)
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onXPathEvaluateEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }

    /**
     * XPathExpression.evaluate(Object item, QName returnType) 的 ENTER 回调插桩。
     * 与 XPathEvaluateMethodVisitor 不同：
     * - XPath.evaluate 检查 arg1 (expression String) 的污点
     * - XPathExpression.evaluate 检查 this (XPathExpression 对象) 的污点，
     *   因为 taint 通过 XPath.compile(taintedExpression) 传播到 XPathExpression 对象
     */
    static class XPathExpressionEvaluateMethodVisitor extends MethodVisitor {
        public XPathExpressionEvaluateMethodVisitor(int api, MethodVisitor mv) {
            super(api, mv);
        }
        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, 0);  // this (XPathExpression) — 携带 compile 传播的污点
            mv.visitVarInsn(Opcodes.ALOAD, 1);  // item (Object) — XML 文档/节点
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, HANDLER_CLASS, "onXPathExpressionEvaluateEnter", "(Ljava/lang/Object;Ljava/lang/Object;)V", false);
        }
    }
}
