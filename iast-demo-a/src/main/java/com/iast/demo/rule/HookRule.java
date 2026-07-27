package com.iast.demo.rule;

/**
 * Hook 规则 —— 表示一个插桩点
 *
 * 字段说明：
 * - type:           规则类型 (HTTP / SOURCE / PROPAGATOR / SINK / SANITIZER / THREAD_TRANSFER)
 * - className:      目标类内部名 (如 java/lang/Runtime)；"*" 表示动态检测（根据字节码模式匹配）
 * - methodName:     目标方法名
 * - descriptor:     目标方法描述符 (JVM 格式)；HTTP 规则存储的是描述符包含模式字符串
 * - handlerClass:   回调处理类内部名 (如 com/iast/demo/handler/SinkHandler)
 * - handlerMethod:  回调处理方法名 (如 onExecEnter)
 * - handlerDescriptor: 回调处理方法描述符
 * - injectPosition: 注入位置 (ENTER = 方法入口, EXIT = 方法出口)
 * - isStatic:       目标方法是否为 static
 */
public class HookRule {

    private final String type;
    private final String className;
    private final String methodName;
    private final String descriptor;
    private final String handlerClass;
    private final String handlerMethod;
    private final String handlerDescriptor;
    private final String injectPosition;
    private final boolean isStatic;

    public HookRule(String type, String className, String methodName, String descriptor,
                    String handlerClass, String handlerMethod, String handlerDescriptor,
                    String injectPosition, boolean isStatic) {
        this.type = type;
        this.className = className;
        this.methodName = methodName;
        this.descriptor = descriptor;
        this.handlerClass = handlerClass;
        this.handlerMethod = handlerMethod;
        this.handlerDescriptor = handlerDescriptor;
        this.injectPosition = injectPosition;
        this.isStatic = isStatic;
    }

    public String getType() { return type; }
    public String getClassName() { return className; }
    public String getMethodName() { return methodName; }
    public String getDescriptor() { return descriptor; }
    public String getHandlerClass() { return handlerClass; }
    public String getHandlerMethod() { return handlerMethod; }
    public String getHandlerDescriptor() { return handlerDescriptor; }
    public String getInjectPosition() { return injectPosition; }
    public boolean isStatic() { return isStatic; }

    @Override
    public String toString() {
        return type + " | " + className + "." + methodName + descriptor
                + " → " + handlerClass + "#" + handlerMethod + handlerDescriptor
                + " @ " + injectPosition + (isStatic ? " (static)" : " (instance)");
    }
}
