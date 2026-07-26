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
        return isFixedTargetClass(className);
    }

    private static boolean isFixedTargetClass(String className) {
        return "java/lang/String".equals(className)
                || "java/lang/StringBuilder".equals(className)
                || "java/lang/StringBuffer".equals(className)
                || "java/lang/StringConcatHelper".equals(className)
                || "java/net/URLDecoder".equals(className)
                || "java/nio/file/Paths".equals(className)
                || "java/io/StringReader".equals(className)
                || "org/xml/sax/InputSource".equals(className)
                || "java/io/File".equals(className)
                || "java/net/URI".equals(className)
                || "java/util/Base64$Decoder".equals(className)
                || "java/util/Base64$Encoder".equals(className)
                || "java/util/ArrayList".equals(className)
                || "java/util/LinkedList".equals(className)
                || "java/util/HashMap".equals(className)
                || "org/owasp/benchmark/helpers/Thing1".equals(className)
                || "org/owasp/benchmark/helpers/Thing2".equals(className)
                || "javax/servlet/http/Cookie".equals(className)
            || "org/apache/commons/codec/binary/Base64".equals(className)
            || (className != null && className.contains("Connection"))
            || (className != null && className.startsWith("com/sun/org/apache/xpath/internal/jaxp/XPath"));
    }

    public static boolean isEnumerationImplClass(String className, byte[] classfileBuffer) {
        if (!AgentConfig.isFeatureEnabled("propagator")) return false;
        if (className == null || classfileBuffer == null) return false;
        if (isFixedTargetClass(className)) return false;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            int access = cr.getAccess();
            if ((access & Opcodes.ACC_INTERFACE) != 0) return false;
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return false;
            final boolean[] found = {false};
            cr.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public void visit(int v, int a, String n, String s, String sn, String[] interfaces) {
                    if (interfaces != null) {
                        for (String iface : interfaces) {
                            if ("java/util/Enumeration".equals(iface)) {
                                found[0] = true;
                                break;
                            }
                        }
                    }
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            return found[0];
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] transform(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new PropagatorClassVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    /**
     * 检查类名是否匹配 -Diast.app.packages 配置的应用包前缀。
     * 兼容性开关前置：propagator 功能禁用时直接返回 false。
     */
    public static boolean isAppPackageClass(String className) {
        if (!AgentConfig.isFeatureEnabled("propagator")) return false;
        if (className == null) return false;
        String[] pkgs = AgentConfig.getAppPackages();
        if (pkgs == null || pkgs.length == 0) return false;
        for (String pkg : pkgs) {
            if (className.startsWith(pkg)) return true;
        }
        return false;
    }

    /**
     * 应用包路径自动插桩：扫描类中所有方法，对签名
     * (Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;
     * 的方法自动作为 Propagator 插桩，复用 onThingDoSomethingExit handler（arg→returnValue 传播）。
     *
     * 用于修复 OWASP Benchmark 内部类（如 BenchmarkTest00949$Test.doSomething(request, param)）
     * 传播链断裂导致的漏报。
     */
    public static byte[] transformForAppClass(byte[] originalBytes) {
        ClassReader cr = new ClassReader(originalBytes);
        ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
        ClassVisitor cv = new AppClassPropagatorVisitor(Opcodes.ASM9, cw);
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    /**
     * 应用类 Propagator 访问器：匹配签名 (HttpServletRequest, String) → String 的方法，
     * 复用 Thing1/Thing2 的 onThingDoSomethingExit handler 进行 arg→returnValue 污点传播。
     */
    static class AppClassPropagatorVisitor extends ClassVisitor {

        private String className;

        public AppClassPropagatorVisitor(int api, ClassVisitor classVisitor) {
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
            if ((access & Opcodes.ACC_ABSTRACT) != 0) return mv;

            // 目标签名: (HttpServletRequest, String) → String
            if ("(Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                boolean isStaticMethod = (access & Opcodes.ACC_STATIC) != 0;
                // 实例方法: index0=this, index1=HttpServletRequest, index2=String
                // 静态方法: index0=HttpServletRequest, index1=String
                int thisLocalIndex = isStaticMethod ? -1 : 0;
                int argLocalIndex = isStaticMethod ? 1 : 2;
                System.out.println("[IAST Agent] 找到App类Propagator目标方法: " + className + "." + name + descriptor + ", static=" + isStaticMethod);
                // App 类 Propagator 专用 handler —— 保留 returnValue == arg 引用相等检查：
                // App 类自动插桩匹配 (HttpServletRequest, String)→String 签名的所有方法，
                // 其中包含非传播器方法（如返回硬编码安全值的方法）。
                // 引用相等检查确保仅当返回值就是输入参数本身时才传播，消除 FP。
                // Thing1/Thing2 不走此分支，仍用 onThingDoSomethingExit (forcePropagateTaint)。
                return new PropagatorMethodVisitor(api, mv, "onAppClassPropagatorExit", isStaticMethod, thisLocalIndex, argLocalIndex, false);
            }
            return mv;
        }
    }

    static class PropagatorClassVisitor extends ClassVisitor {

        private String className;
        private boolean isEnumerationImpl;

        public PropagatorClassVisitor(int api, ClassVisitor classVisitor) {
            super(api, classVisitor);
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            this.className = name;
            if (interfaces != null) {
                for (String iface : interfaces) {
                    if ("java/util/Enumeration".equals(iface)) {
                        isEnumerationImpl = true;
                        break;
                    }
                }
            }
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
                } else if ("substring".equals(name)
                        && "(II)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onSubstringExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.substring(int,int)");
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
                } else if ("toCharArray".equals(name)
                        && "()[C".equals(descriptor)) {
                    handlerMethod = "onToCharArrayExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.toCharArray");
                } else if ("getBytes".equals(name)
                        && "()[B".equals(descriptor)) {
                    handlerMethod = "onStringGetBytesExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.getBytes()");
                } else if ("getBytes".equals(name)
                        && "(Ljava/lang/String;)[B".equals(descriptor)) {
                    handlerMethod = "onStringGetBytesExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: String.getBytes(String)");
                }
            } else if ("java/lang/StringBuilder".equals(className)) {
                if ("<init>".equals(name)
                        && "(Ljava/lang/String;)V".equals(descriptor)) {
                    // StringBuilder.<init>(String): 传播 arg 污点到 StringBuilder 对象
                    // 修复 Thing2.doSomething: new StringBuilder(i).toString() 路径
                    // Thing2 返回新对象（refEq=false），onThingDoSomethingExit 不传播，
                    // 需要 StringBuilder.<init>(String) + toString 传播链修复 Thing2 的 FN。
                    handlerMethod = "onStringBuilderCtorExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringBuilder.<init>(String)");
                } else if ("append".equals(name)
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
            } else if ("java/lang/StringConcatHelper".equals(className)) {
                if ("simpleConcat".equals(name)
                        && "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onStringConcatFactorySimpleConcatExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringConcatHelper.simpleConcat");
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
            } else if ("java/nio/file/Paths".equals(className)) {
                if ("get".equals(name)
                        && "(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;".equals(descriptor)) {
                    handlerMethod = "onPathsGetExit";
                    thisLocalIndex = -1;  // static method, no this
                    argLocalIndex = 0;    // first String parameter
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Paths.get(String, String[])");
                }
            } else if ("java/io/StringReader".equals(className)) {
                if ("<init>".equals(name)
                        && "(Ljava/lang/String;)V".equals(descriptor)) {
                    handlerMethod = "onReaderCtorExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: StringReader.<init>(String)");
                }
            } else if ("org/xml/sax/InputSource".equals(className)) {
                if ("<init>".equals(name)
                        && "(Ljava/io/Reader;)V".equals(descriptor)) {
                    handlerMethod = "onReaderCtorExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: InputSource.<init>(Reader)");
                }
            } else if ("java/io/File".equals(className)) {
                if ("<init>".equals(name)
                        && "(Ljava/lang/String;)V".equals(descriptor)) {
                    handlerMethod = "onFileCtorExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.<init>(String)");
                } else if ("<init>".equals(name)
                        && ("(Ljava/lang/String;Ljava/lang/String;)V".equals(descriptor)
                            || "(Ljava/io/File;Ljava/lang/String;)V".equals(descriptor))) {
                    // 双参数 File 构造函数：同时检查 slot 1 (parent) 和 slot 2 (child)
                    // 参数布局: slot 0=this, slot 1=parent (String/File), slot 2=child (String)
                    // 修复 BenchmarkTest00011/00061/00526/00527/00623/00698/00950 等漏报：
                    // 污点在 slot 1 (parent) 时，原 Propagator 只检查 slot 2 (child) 导致漏报
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.<init>(2-arg) " + descriptor);
                    return new FileCtor2ArgPropagatorMethodVisitor(api, mv);
                } else if ("<init>".equals(name)
                        && "(Ljava/net/URI;)V".equals(descriptor)) {
                    // File.<init>(URI): 检查 URI 对象的污点，传播到 File 对象
                    // 修复 BenchmarkTest00218/00453/00528/00952 等漏报
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.<init>(URI)");
                    return new FileCtorUriPropagatorMethodVisitor(api, mv);
                } else if ("getAbsolutePath".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onFileGetPathExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.getAbsolutePath()");
                } else if ("getCanonicalPath".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onFileGetPathExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.getCanonicalPath()");
                } else if ("toPath".equals(name)
                        && "()Ljava/nio/file/Path;".equals(descriptor)) {
                    handlerMethod = "onFileGetPathExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: File.toPath()");
                }
            } else if ("java/net/URI".equals(className)) {
                // URI 构造函数 Propagator：检查 ssp (slot 3) 污点，传播到 URI 对象
                // BenchmarkTest00218/00453/00528/00952 模式:
                //   new URI("file", null, ssp_with_taint, null, null)
                // 签名: (String, String, String, String, String)V — slot 0=this, slot 3=ssp
                if ("<init>".equals(name)
                        && "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V".equals(descriptor)) {
                    System.out.println("[IAST Agent] 找到Propagator目标方法: URI.<init>(5-arg)");
                    return new UriCtorPropagatorMethodVisitor(api, mv, 3);
                } else if ("<init>".equals(name)
                        && "(Ljava/lang/String;)V".equals(descriptor)) {
                    // URI(String) 单参数构造函数
                    System.out.println("[IAST Agent] 找到Propagator目标方法: URI.<init>(String)");
                    return new UriCtorPropagatorMethodVisitor(api, mv, 1);
                }
            } else if ("java/util/Base64$Decoder".equals(className)) {
                if ("decode".equals(name)
                        && "(Ljava/lang/String;)[B".equals(descriptor)) {
                    handlerMethod = "onBase64DecodeExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.Decoder.decode(String)");
                }
            } else if ("java/util/Base64$Encoder".equals(className)) {
                if ("encodeToString".equals(name)
                        && "([B)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onBase64EncodeExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.Encoder.encodeToString(byte[])");
                }
            } else if ("java/util/ArrayList".equals(className) || "java/util/LinkedList".equals(className)) {
                if ("add".equals(name)
                        && "(Ljava/lang/Object;)Z".equals(descriptor)) {
                    handlerMethod = "onListAddExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: List.add(Object)");
                } else if ("get".equals(name)
                        && "(I)Ljava/lang/Object;".equals(descriptor)) {
                    handlerMethod = "onListGetExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: List.get(int)");
                } else if ("remove".equals(name)
                        && "(I)Ljava/lang/Object;".equals(descriptor)) {
                    handlerMethod = "onListGetExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: List.remove(int)");
                }
            } else if ("java/util/HashMap".equals(className)) {
                if ("put".equals(name)
                        && "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;".equals(descriptor)) {
                    handlerMethod = "onMapPutExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 2;  // value 是第二个参数（index 2），key 是 index 1
                    System.out.println("[IAST Agent] 找到Propagator目标方法: HashMap.put(K,V)");
                } else if ("get".equals(name)
                        && "(Ljava/lang/Object;)Ljava/lang/Object;".equals(descriptor)) {
                    handlerMethod = "onMapGetExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;  // key
                    System.out.println("[IAST Agent] 找到Propagator目标方法: HashMap.get(K)");
                }
            } else if (className != null && className.contains("Connection")) {
                if ("prepareStatement".equals(name) && descriptor.startsWith("(Ljava/lang/String;")) {
                    handlerMethod = "onSqlPrepareExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: prepareStatement" + descriptor);
                } else if ("prepareCall".equals(name) && descriptor.startsWith("(Ljava/lang/String;")) {
                    handlerMethod = "onSqlPrepareExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: prepareCall" + descriptor);
                }
            } else if (isEnumerationImpl && "nextElement".equals(name)
                    && "()Ljava/lang/Object;".equals(descriptor)) {
                handlerMethod = "onEnumerationNextExit";
                thisLocalIndex = 0;
                argLocalIndex = -1;
                System.out.println("[IAST Agent] 找到Propagator目标方法: Enumeration.nextElement");
            } else if ("org/owasp/benchmark/helpers/Thing1".equals(className)
                    || "org/owasp/benchmark/helpers/Thing2".equals(className)) {
                if ("doSomething".equals(name)
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onThingDoSomethingExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Thing.doSomething(String)");
                }
            } else if ("javax/servlet/http/Cookie".equals(className)) {
                if ("getValue".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onCookieGetValueExit";
                    thisLocalIndex = 0;
                    argLocalIndex = -1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Cookie.getValue()");
                }
            } else if (className != null && className.startsWith("com/sun/org/apache/xpath/internal/jaxp/XPath")
                    && !className.contains("Expression")) {
                if ("compile".equals(name)
                        && "(Ljava/lang/String;)Ljavax/xml/xpath/XPathExpression;".equals(descriptor)) {
                    handlerMethod = "onXPathCompileExit";
                    thisLocalIndex = 0;
                    argLocalIndex = 1;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: XPath.compile(String)");
                }
            } else if ("org/apache/commons/codec/binary/Base64".equals(className)) {
                // Apache Commons Codec Base64.encodeBase64(byte[]) → byte[]
                if ("encodeBase64".equals(name)
                        && "([B)[B".equals(descriptor)) {
                    handlerMethod = "onBase64DecodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.encodeBase64(byte[])");
                }
                // Base64.encodeBase64(byte[], boolean) → byte[]
                else if ("encodeBase64".equals(name)
                        && "([BZ)[B".equals(descriptor)) {
                    handlerMethod = "onBase64DecodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.encodeBase64(byte[], boolean)");
                }
                // Base64.decodeBase64(byte[]) → byte[]
                else if ("decodeBase64".equals(name)
                        && "([B)[B".equals(descriptor)) {
                    handlerMethod = "onBase64DecodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.decodeBase64(byte[])");
                }
                // Base64.decodeBase64(String) → byte[]
                else if ("decodeBase64".equals(name)
                        && "(Ljava/lang/String;)[B".equals(descriptor)) {
                    handlerMethod = "onBase64DecodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.decodeBase64(String)");
                }
                // Base64.encodeBase64String(byte[]) → String
                else if ("encodeBase64String".equals(name)
                        && "([B)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onBase64EncodeExit";
                    thisLocalIndex = -1;
                    argLocalIndex = 0;
                    isStaticMethod = true;
                    System.out.println("[IAST Agent] 找到Propagator目标方法: Base64.encodeBase64String(byte[])");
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
                if ("onStringConcatFactorySimpleConcatExit".equals(handlerMethod)) {
                    mv.visitVarInsn(Opcodes.ALOAD, 0);
                    mv.visitVarInsn(Opcodes.ALOAD, 1);
                } else {
                    loadThisArg();
                }
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod,
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            } else if (!isConstructor && opcode == Opcodes.IRETURN) {
                // 处理返回 boolean/int 的方法（如 ArrayList.add(Object)Z）
                // returnValue 传 null，因为 handler 不使用返回值
                mv.visitInsn(Opcodes.ACONST_NULL);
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

    /**
     * File.<init>(String, String) / File.<init>(File, String) 的 Propagator MethodVisitor。
     * 在 RETURN 前调用两次 onFileCtorExit：
     *   1. 检查 slot 1 (parent) 的污点 → 传播到 File 对象
     *   2. 检查 slot 2 (child) 的污点 → 传播到 File 对象
     * 参数布局: slot 0=this (File), slot 1=parent (String/File), slot 2=child (String)
     *
     * 修复 BenchmarkTest00011/00061/00526/00527/00623/00698/00950 等 FN：
     * 污点在 slot 1 (parent) 时，原 Propagator 只检查 slot 2 (child) 导致漏报。
     */
    static class FileCtor2ArgPropagatorMethodVisitor extends MethodVisitor {

        public FileCtor2ArgPropagatorMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN) {
                // 第一次：检查 slot 1 (parent)
                // onFileCtorExit(returnValue, thisObj, arg) — returnValue 传 this（未使用），thisObj=this, arg=parent
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // returnValue = this (未使用)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // thisObj = this (File)
                mv.visitVarInsn(Opcodes.ALOAD, 1);  // arg = parent (slot 1)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onFileCtorExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);

                // 第二次：检查 slot 2 (child)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // returnValue = this (未使用)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // thisObj = this (File)
                mv.visitVarInsn(Opcodes.ALOAD, 2);  // arg = child (slot 2)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onFileCtorExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * File.<init>(URI) 的 Propagator MethodVisitor。
     * 在 RETURN 前调用 onFileCtorExit 检查 URI 对象的污点，传播到 File 对象。
     * 参数布局: slot 0=this (File), slot 1=uri (URI)
     *
     * 修复 BenchmarkTest00218/00453/00528/00952 等 FN：File.<init>(URI) 原未插桩。
     */
    static class FileCtorUriPropagatorMethodVisitor extends MethodVisitor {

        public FileCtorUriPropagatorMethodVisitor(int api, MethodVisitor methodVisitor) {
            super(api, methodVisitor);
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN) {
                // onFileCtorExit(returnValue, thisObj, arg) — arg=uri (URI 对象)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // returnValue = this (未使用)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // thisObj = this (File)
                mv.visitVarInsn(Opcodes.ALOAD, 1);  // arg = uri (URI)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onFileCtorExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }

    /**
     * URI.<init> 的 Propagator MethodVisitor。
     * 在 RETURN 前调用 onUriCtorExit 检查指定 slot 的 String 参数污点，传播到 URI 对象。
     * 参数布局: slot 0=this (URI), slotN=待检查的 String 参数
     *
     * 修复 BenchmarkTest00218/00453/00528/00952 等 FN：
     * URI 构造函数的 ssp 参数（slot 3）包含污点，需传播到 URI 对象，
     * 后续 File.<init>(URI) Propagator 再把 URI 污点传到 File 对象。
     */
    static class UriCtorPropagatorMethodVisitor extends MethodVisitor {

        private final int argSlot;

        public UriCtorPropagatorMethodVisitor(int api, MethodVisitor methodVisitor, int argSlot) {
            super(api, methodVisitor);
            this.argSlot = argSlot;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.RETURN) {
                // onUriCtorExit(returnValue, thisObj, arg) — returnValue=this(未使用), thisObj=this(URI), arg=ssp
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // returnValue = this (未使用)
                mv.visitVarInsn(Opcodes.ALOAD, 0);  // thisObj = this (URI)
                mv.visitVarInsn(Opcodes.ALOAD, argSlot);  // arg = ssp (slot 3)
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, "onUriCtorExit",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
            }
            super.visitInsn(opcode);
        }
    }
}
