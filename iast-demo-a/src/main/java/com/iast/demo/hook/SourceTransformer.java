package com.iast.demo.hook;

import org.objectweb.asm.*;

import java.util.HashSet;
import java.util.Set;

/**
 * Source Transformer —— 在用户输入相关方法出口注入回调
 *
 * 桩点：
 * - ServletRequest.getParameter(String) —— Servlet 原生参数获取
 * - ServletRequest.getHeader(String) —— HTTP 请求头获取
 * - ServletRequest.getQueryString() —— 查询字符串整串获取
 * - RequestParamMethodArgumentResolver.resolveName —— Spring MVC @RequestParam 参数绑定出口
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
        private String className;

        public SourceDetector() {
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

            // Tomcat 请求类的 getParameter / getHeader / getQueryString
            if (isTomcatRequestClass()) {
                if (("getParameter".equals(name) || "getHeader".equals(name))
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getQueryString".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getHeaders".equals(name)
                        && "(Ljava/lang/String;)Ljava/util/Enumeration;".equals(descriptor)) {
                    isTarget = true;
                }
                // getHeaderNames() 返回所有 header 名字的 Enumeration
                // BenchmarkTest00219/00222 等用例将 header 名字（非值）作为污点参数
                if ("getHeaderNames".equals(name)
                        && "()Ljava/util/Enumeration;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getParameterMap".equals(name)
                        && "()Ljava/util/Map;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getParameterValues".equals(name)
                        && "(Ljava/lang/String;)[Ljava/lang/String;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getParameterNames".equals(name)
                        && "()Ljava/util/Enumeration;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getInputStream".equals(name)
                        && "()Ljavax/servlet/ServletInputStream;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getReader".equals(name)
                        && "()Ljava/io/BufferedReader;".equals(descriptor)) {
                    isTarget = true;
                }
                if ("getCookies".equals(name)
                        && "()[Ljavax/servlet/http/Cookie;".equals(descriptor)) {
                    isTarget = true;
                }
            }
            // Spring MVC 参数绑定
            if ("resolveName".equals(name)
                    && "(Ljava/lang/String;Lorg/springframework/core/MethodParameter;Lorg/springframework/web/context/request/NativeWebRequest;)Ljava/lang/Object;".equals(descriptor)) {
                isTarget = true;
            }
            return null;
        }

        private boolean isTomcatRequestClass() {
            return "org/apache/catalina/connector/RequestFacade".equals(className)
                    || "org/apache/catalina/core/ApplicationHttpRequest".equals(className)
                    || "org/apache/catalina/core/ApplicationRequest".equals(className);
        }
    }

    public static byte[] transform(byte[] originalBytes, ClassLoader loader) {
        try {
            ClassReader cr = new ClassReader(originalBytes);
            ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
            ClassVisitor cv = new SourceClassVisitor(Opcodes.ASM9, cw);
            cr.accept(cv, ClassReader.EXPAND_FRAMES);
            byte[] result = cw.toByteArray();
            System.out.println("[IAST Agent] Source transform 完成, 输出=" + result.length + " 字节");
            return result;
        } catch (Exception e) {
            System.err.println("[IAST Agent] Source transform 异常: " + e.getMessage());
            e.printStackTrace();
            return null;
        }
    }

    static class SourceClassVisitor extends ClassVisitor {

        private String className;

        public SourceClassVisitor(int api, ClassVisitor classVisitor) {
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

            String handlerMethod;
            String handlerDesc;
            boolean staticMethod = (access & Opcodes.ACC_STATIC) != 0;

            if (isTomcatRequestClass()) {
                if (("getParameter".equals(name) || "getHeader".equals(name))
                        && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "getParameter".equals(name) ? "onGetParameterExit" : "onGetHeaderExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: " + name);
                } else if ("getQueryString".equals(name)
                        && "()Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onGetQueryStringExit";
                    // getQueryString 无参数，handler 只需 (returnValue, ownerObj)
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getQueryString");
                } else if ("getHeaders".equals(name)
                        && "(Ljava/lang/String;)Ljava/util/Enumeration;".equals(descriptor)) {
                    handlerMethod = "onGetHeadersExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getHeaders");
                } else if ("getHeaderNames".equals(name)
                        && "()Ljava/util/Enumeration;".equals(descriptor)) {
                    // getHeaderNames() 无参数，handler 只需 (returnValue, ownerObj)
                    handlerMethod = "onGetHeaderNamesExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getHeaderNames");
                } else if ("getParameterMap".equals(name)
                        && "()Ljava/util/Map;".equals(descriptor)) {
                    handlerMethod = "onGetParameterMapExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getParameterMap");
                } else if ("getParameterValues".equals(name)
                        && "(Ljava/lang/String;)[Ljava/lang/String;".equals(descriptor)) {
                    handlerMethod = "onGetParameterValuesExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getParameterValues");
                } else if ("getParameterNames".equals(name)
                        && "()Ljava/util/Enumeration;".equals(descriptor)) {
                    handlerMethod = "onGetParameterNamesExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";
                    System.out.println("[IAST Agent] 找到Source目标方法: getParameterNames");
                } else if ("getInputStream".equals(name)
                        && "()Ljavax/servlet/ServletInputStream;".equals(descriptor)) {
                    handlerMethod = "onGetInputStreamExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";  // returnValue, requestObj
                    System.out.println("[IAST Agent] 找到Source目标方法: getInputStream");
                } else if ("getReader".equals(name)
                        && "()Ljava/io/BufferedReader;".equals(descriptor)) {
                    handlerMethod = "onGetReaderExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";  // returnValue, requestObj
                    System.out.println("[IAST Agent] 找到Source目标方法: getReader");
                } else if ("getCookies".equals(name)
                        && "()[Ljavax/servlet/http/Cookie;".equals(descriptor)) {
                    handlerMethod = "onGetCookiesExit";
                    handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;)V";  // returnValue, requestObj
                    System.out.println("[IAST Agent] 找到Source目标方法: getCookies");
                } else {
                    return mv;
                }
            } else if ("resolveName".equals(name)
                    && "(Ljava/lang/String;Lorg/springframework/core/MethodParameter;Lorg/springframework/web/context/request/NativeWebRequest;)Ljava/lang/Object;".equals(descriptor)) {
                handlerMethod = "onResolveNameExit";
                handlerDesc = "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
                System.out.println("[IAST Agent] 找到Source目标方法: resolveName");
            } else {
                return mv;
            }

            return new SourceMethodVisitor(api, mv, handlerMethod, handlerDesc, staticMethod);
        }

        private boolean isTomcatRequestClass() {
            return "org/apache/catalina/connector/RequestFacade".equals(className)
                    || "org/apache/catalina/core/ApplicationHttpRequest".equals(className)
                    || "org/apache/catalina/core/ApplicationRequest".equals(className);
        }
    }

    static class SourceMethodVisitor extends MethodVisitor {

        private final String handlerMethod;
        private final String handlerDesc;
        private final boolean staticMethod;

        public SourceMethodVisitor(int api, MethodVisitor methodVisitor, String handlerMethod,
                                   String handlerDesc, boolean staticMethod) {
            super(api, methodVisitor);
            this.handlerMethod = handlerMethod;
            this.handlerDesc = handlerDesc;
            this.staticMethod = staticMethod;
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode == Opcodes.ARETURN) {
                mv.visitInsn(Opcodes.DUP);
                if (staticMethod) {
                    mv.visitInsn(Opcodes.ACONST_NULL);
                } else {
                    mv.visitVarInsn(Opcodes.ALOAD, 0);
                }
                // 只对 3 参数 handler 推 ALOAD 1（参数名）
                if (handlerDesc.endsWith("Ljava/lang/String;)V")) {
                    mv.visitVarInsn(Opcodes.ALOAD, 1);
                }
                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                        HANDLER_CLASS, handlerMethod, handlerDesc, false);
            }
            super.visitInsn(opcode);
        }
    }
}
