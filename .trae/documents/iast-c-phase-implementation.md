# IAST C 阶段实现计划

## 概述
C 阶段包含 5 个子任务（C1-C5）。C1 已完成并编译通过，C2+C3 大部分完成但有重复代码，C4 有语法错误待修复，C5 未开始。此外，IastTransformer 有重复路由块和格式问题。

## 当前状态分析

### 已完成
- C1 Propagator 补全：9 个新传播点，PropagatorStyle 枚举，编译通过
- C2 SSRF Sink：SinkTransformer + SinkHandler 代码已写，但 SinkHandler 有重复方法
- C3 Path Traversal Sink：同上

### 待修复
1. **SanitizerTransformer.java** — 全文件字符串字面量缺少双引号（约20+处），需要重写整个文件
2. **SanitizerHandler.java** — 字符串字面量缺少双引号（约5+处），需要重写整个文件
3. **SinkHandler.java** — `onHttpUrlConnectEnter` 和 `onFileInputStreamCtorEnter` 被重复定义（163-183行 vs 194-210行，185-192行 vs 213-219行）
4. **IastTransformer.java** — PreparedStatement Sanitizer 路由重复（80-85行 vs 88-92行），格式混乱

### 待实现
5. **TaintRunnableWrapper.java** — C5 线程池跨线程传播的核心包装类（需新建）
6. **ThreadTransferTransformer.java** — 添加 `isThreadPoolExecutorClass()` + `ThreadPoolExecuteMethodVisitor`
7. **ThreadTransferHandler.java** — 添加 `wrapIfNeeded(Runnable)` 方法
8. **hook-rules.json** — 添加 C2/C3/C4/C5 规则 + retransformClasses 补全

## 实施步骤

### Step 1: 修复 SanitizerTransformer.java 语法错误
**文件**: `iast-demo-a/src/main/java/com/iast/demo/hook/SanitizerTransformer.java`
**操作**: 重写整个文件，修复所有缺少双引号的字符串字面量

需要修复的位置（列举关键错误）：
- L24: `com/iast/demo/handler/SanitizerHandler` → `"com/iast/demo/handler/SanitizerHandler"`
- L27: `java/lang/Integer.equals(className)` → `"java/lang/Integer".equals(className)`
- L40: `java/sql/PreparedStatement.equals(className)` → `"java/sql/PreparedStatement".equals(className)`
- L55-56: `setString.equals(name)` → `"setString".equals(name)`, `(ILjava/lang/String;)` → `"(ILjava/lang/String;)"`
- L89-90: `parseInt.equals(name)` → `"parseInt".equals(name)`, `(Ljava/lang/String;)I.equals(descriptor)` → `"(Ljava/lang/String;)I".equals(descriptor)`
- L91: `[IAST Agent] 找到Sanitizer目标方法: Integer.parseInt)` → `"[IAST Agent] 找到Sanitizer目标方法: Integer.parseInt")`
- L96-98: 类似的 parseLong 错误
- L103-104: setString 描述符缺少引号
- L138-139: `java/lang/Integer`, `valueOf`, `(I)Ljava/lang/Integer;` 缺少引号
- L142-143: `onParseIntExit`, `(Ljava/lang/Object;Ljava/lang/Object;)V` 缺少引号
- L166-171: Long 相关缺少引号
- L200-202: onSetStringExit 相关缺少引号

### Step 2: 修复 SanitizerHandler.java 语法错误
**文件**: `iast-demo-a/src/main/java/com/iast/demo/handler/SanitizerHandler.java`
**操作**: 重写整个文件

需要修复的位置：
- L29: `Integer.parseInt` → `"Integer.parseInt"`
- L38: `Long.parseLong` → `"Long.parseLong"`
- L49: `PreparedStatement.setString` → `"PreparedStatement.setString"`
- L60-61: `[IAST] Sanitizer净化污点:  + sanitizerMethod` → `"[IAST] Sanitizer净化污点: " + sanitizerMethod`
- L61: `( + truncate(...)` → `"(" + truncate(...)`
- L67: `...` → `"..."`

### Step 3: 修复 SinkHandler.java 重复方法
**文件**: `iast-demo-a/src/main/java/com/iast/demo/handler/SinkHandler.java`
**操作**: 删除重复的 `onHttpUrlConnectEnter`（L194-210）和 `onFileInputStreamCtorEnter`（L213-219）

### Step 4: 修复 IastTransformer.java 格式和重复
**文件**: `iast-demo-a/src/main/java/com/iast/demo/demo/IastTransformer.java`
**操作**:
- 删除重复的 PreparedStatement Sanitizer 路由块（L88-92）
- 修复格式（换行、缩进）
- 确保 SSRF Sink、Sanitizer、PreparedStatement Sanitizer、ThreadTransfer、ThreadPoolExecutor 各路由块之间有适当换行

### Step 5: 实现 C5 - TaintRunnableWrapper.java
**文件**: `iast-demo-a/src/main/java/com/iast/demo/core/TaintRunnableWrapper.java`（新建）
**实现**:
```java
package com.iast.demo.core;

/**
 * 污点传播 Runnable 包装器 —— 线程池跨线程传播的核心
 *
 * 当 ThreadPoolExecutor.execute(Runnable) 被调用时，
 * 把 Runnable 包装成 TaintRunnableWrapper，
 * 在 run() 方法中恢复父线程的污点上下文。
 */
public class TaintRunnableWrapper implements Runnable {
    private final Runnable delegate;
    private final TaintContext.TaintTransfer transfer;

    public TaintRunnableWrapper(Runnable delegate, TaintContext.TaintTransfer transfer) {
        this.delegate = delegate;
        this.transfer = transfer;
    }

    @Override
    public void run() {
        try {
            // 恢复父线程的污点数据
            TaintContext.restoreFromTransfer(transfer);
            delegate.run();
        } finally {
            TaintContext.leaveRequest();
        }
    }
}
```

### Step 6: 修改 TaintContext.java 添加 restoreFromTransfer
**文件**: `iast-demo-a/src/main/java/com/iast/demo/core/TaintContext.java`
**操作**: 在 `receiveFromParentThread()` 方法后添加 `restoreFromTransfer(TaintTransfer)` 方法

```java
/** TaintRunnableWrapper.run() 中调用：从传递数据包恢复污点上下文 */
public static void restoreFromTransfer(TaintTransfer transfer) {
    if (transfer == null) return;
    taintStringMap.get().putAll(transfer.stringTaints);
    inRequest.set(true);
    httpRequest.set(transfer.httpRequest);
    httpResponse.set(transfer.httpResponse);
    System.out.println("[IAST] 🔄 线程池恢复污点: " + Thread.currentThread().getName()
            + ", 恢复 " + transfer.stringTaints.size() + " 个值级污点");
}
```

### Step 7: 修改 ThreadTransferHandler.java 添加 wrapIfNeeded
**文件**: `iast-demo-a/src/main/java/com/iast/demo/handler/ThreadTransferHandler.java`
**操作**: 添加 `wrapIfNeeded(Runnable)` 静态方法

```java
/**
 * ThreadPoolExecutor.execute(Runnable) 入口回调
 * 如果当前在请求上下文中，将 Runnable 包装为 TaintRunnableWrapper
 * @param runnable 原始 Runnable 参数
 * @return 包装后的 Runnable（如果当前在请求上下文中），否则原样返回
 */
public static Runnable wrapIfNeeded(Runnable runnable) {
    if (!TaintContext.isInRequest()) return runnable;
    if (runnable == null) return runnable;
    // 已经包装过，避免重复包装
    if (runnable instanceof TaintRunnableWrapper) return runnable;

    // 构建传递数据包
    TaintContext.TaintTransfer transfer = new TaintContext.TaintTransfer(
            TaintContext.getTaintStringMap(),
            TaintContext.getHttpRequest(),
            TaintContext.getHttpResponse());

    System.out.println("[IAST] 🔄 ThreadPoolExecutor 包装 Runnable: " + runnable.getClass().getName()
            + ", 传递 " + transfer.stringTaints.size() + " 个值级污点");
    return new TaintRunnableWrapper(runnable, transfer);
}
```

### Step 8: 修改 ThreadTransferTransformer.java 添加 ThreadPoolExecutor
**文件**: `iast-demo-a/src/main/java/com/iast/demo/hook/ThreadTransferTransformer.java`
**操作**:
1. 添加 `isThreadPoolExecutorClass(String className)` 方法
2. 添加 `ThreadPoolExecuteMethodVisitor` 内部类
3. 在 `ThreadClassVisitor` 中添加 ThreadPoolExecutor.execute() 匹配（或创建新的 ClassVisitor）

ThreadPoolExecutor.execute() 的插桩逻辑（ENTER）：
```
ALOAD 1  // 加载 Runnable 参数（slot 1，因为 execute 不是 static，slot 0=this）
INVOKESTATIC ThreadTransferHandler.wrapIfNeeded(Runnable)Runnable
ASTORE 1  // 替换原始 Runnable 为包装后的
```

### Step 9: 更新 hook-rules.json
**文件**: `iast-demo-a/src/main/resources/hook-rules.json`
**操作**: 添加以下规则：

C2 SSRF:
```json
{"type":"SINK","className":"java/net/HttpURLConnection","methodName":"connect","descriptor":"()V","handlerClass":"com/iast/demo/handler/SinkHandler","handlerMethod":"onHttpUrlConnectEnter","handlerDescriptor":"(Ljava/lang/Object;)V","injectPosition":"ENTER","isStatic":false}
```

C3 Path Traversal:
```json
{"type":"SINK","className":"java/io/FileInputStream","methodName":"<init>","descriptor":"(Ljava/lang/String;)V","handlerClass":"com/iast/demo/handler/SinkHandler","handlerMethod":"onFileInputStreamCtorEnter","handlerDescriptor":"(Ljava/lang/Object;Ljava/lang/Object;)V","injectPosition":"ENTER","isStatic":false}
```

C4 PreparedStatement Sanitizer:
```json
{"type":"SANITIZER","className":"java/sql/PreparedStatement","methodName":"setString","descriptor":"(ILjava/lang/String;)V","handlerClass":"com/iast/demo/handler/SanitizerHandler","handlerMethod":"onSetStringExit","handlerDescriptor":"(Ljava/lang/Object;Ljava/lang/Object;)V","injectPosition":"EXIT","isStatic":false}
```

C5 ThreadPoolExecutor:
```json
{"type":"THREAD_TRANSFER","className":"java/util/concurrent/ThreadPoolExecutor","methodName":"execute","descriptor":"(Ljava/lang/Runnable;)V","handlerClass":"com/iast/demo/handler/ThreadTransferHandler","handlerMethod":"wrapIfNeeded","handlerDescriptor":"(Ljava/lang/Runnable;)Ljava/lang/Runnable;","injectPosition":"ENTER","isStatic":true}
```

retransformClasses 追加:
```json
"java.io.FileInputStream",
"java.util.concurrent.ThreadPoolExecutor"
```

### Step 10: 编译验证
```bash
cd iast-demo-a && mvn compile
```

### Step 11: 靶场验证
1. 构建 agent jar
2. 启动 mini-vuln-lab 带 agent
3. 测试所有 C 阶段端点：
   - /ssrf/fetch?url=http://example.com → 应检测到 SSRF
   - /pathtraversal/read=file=/etc/passwd → 应检测到 PathTraversal
   - /sqli/safe?name=test → PreparedStatement.setString 应净化污点
   - /rce/threadpool?cmd=whoami → 应检测到 ThreadPoolExecutor 跨线程命令注入
   - /rce/thread?cmd=whoami → 确认原有 Thread.start() 仍然工作

### Step 12: Git 提交
```bash
git add -A && git commit -m "C阶段：SSRF/PathTraversal Sink, PreparedStatement Sanitizer, ThreadPoolExecutor跨线程传播"
git push
```

## 注意事项
1. SanitizerTransformer.java 的 ParseIntMethodVisitor 中，DUP + 装箱的顺序需要仔细处理：先 ALOAD 0（加载参数），再 DUP 返回值 + 装箱，但当前实现是先 ALOAD 0 再 DUP。这会导致栈操作错误——需要在 DUP 之前就 ALOAD 0，然后 DUP + box，这样栈是 [input, int_result, Integer_object]。当前实现是先 ALOAD 0 再 DUP，栈变成 [input, int_result, int_result]，然后 box 变成 [input, int_result, Integer_object]。看起来是正确的。
2. SinkTransformer 的 FileInputStreamCtorMethodVisitor 匹配条件 `<init> + (Ljava/lang/String;)V` 会被路由到 SinkTransformer 的所有类中的 String 构造函数匹配到，但由于 IastTransformer 只对 `isTargetClass` 匹配的类路由，而 `isTargetClass` 只匹配 `java/io/FileInputStream`，所以是安全的。
3. TaintRunnableWrapper 需要放在 `com.iast.demo.core` 包中（与 TaintContext 同包），以便访问 TaintTransfer 内部类。
4. ThreadTransferHandler.wrapIfNeeded 需要导入 TaintRunnableWrapper 和 TaintContext.TaintTransfer。
