# IAST C 阶段实现计划

## Context

B 阶段完成了 JSON 配置驱动、SQL 注入、Sanitizer、去重、跨线程传递。C 阶段补的缺口：Propagator 传播链断裂、漏洞类型单一（只有命令注入+SQL注入）、Sanitizer 覆盖不足、跨线程只支持 Thread.start()。

## 实施顺序

### C1: 补全 Propagator（最高优先级）

当前传播链断裂导致大量依赖子串回退。补全后减少对 `findSubstringTaint` 的依赖。

| 步骤 | 方法 | 描述符 | Handler | 技术点 |
|:---|:---|:---|:---|:---|
| C1.1 | StringBuilder.toString() | ()Ljava/lang/String; | onBuilderToStringExit（已有） | PropagatorTransformer 添加匹配分支；无 arg 参数，handler 传 null |
| C1.2 | StringBuffer.toString() | ()Ljava/lang/String; | onBuilderToStringExit | 同上 |
| C1.3 | String.format(String,Object...) | (Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String; | onStringFormatExit（新增） | static 方法；只检查 fmt 是否为污点 |
| C1.4 | String.replace(CharSequence,CharSequence) | (Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String; | onStringReplaceExit（新增） | 检查 this 和 replacement |
| C1.5 | String.substring(int) | (I)Ljava/lang/String; | onSubstringExit（新增） | 只检查 this，arg 传 null |
| C1.6 | String.substring(int,int) | (II)Ljava/lang/String; | onSubstringExit | 同上 |
| C1.7 | String.toLowerCase() | ()Ljava/lang/String; | onCaseConvertExit（新增） | 只检查 this |
| C1.8 | String.toUpperCase() | ()Ljava/lang/String; | onCaseConvertExit | 同上 |
| C1.9 | String.valueOf(Object) | (Ljava/lang/Object;)Ljava/lang/String; | onStringValueOfExit（新增） | static 方法，检查 arg |

**修改文件：**
- `PropagatorTransformer.java` — 添加方法匹配 + MethodVisitor（toString 需要专用 Visitor 因为无 arg）
- `PropagatorHandler.java` — 添加 5 个新 Handler 方法
- `hook-rules.json` — 添加规则条目
- `mini-vuln-lab/VulnController.java` — 添加 Propagator 测试接口

**验证：** mini-vuln-lab 新接口，确认传播路径中出现对应 Propagator 名称而非仅靠子串回退。

### C2: SSRF Sink（HttpURLConnection）

owasp-lab SSRF 使用 `new URL(url).openConnection()` → `HttpURLConnection.connect()`。

| 步骤 | 内容 |
|:---|:---|
| C2.1 | SinkTransformer 添加 HttpURLConnection.connect() 匹配（ENTER 插桩） |
| C2.2 | SinkHandler 添加 onHttpUrlConnectEnter()，反射取 URL 做污点检查，vulnType = "SSRF" |
| C2.3 | SinkTransformer.isHttpUrlConnectionClass() — 动态检测子类（类直接父类 == java/net/HttpURLConnection） |
| C2.4 | IastTransformer 添加路由 |
| C2.5 | hook-rules.json 添加规则 + retransformClasses 添加 java.net.HttpURLConnection |

**技术挑战：**
- HttpURLConnection 是抽象类，connect() 在子类中实现（如 sun.net.www.protocol.http.HttpURLConnection），需要动态检测
- URL 字符串是新对象，对象级检查可能失效，需依赖值级检查（与 SQL 注入类似）

**修改文件：**
- `SinkTransformer.java` — 添加 connect() 方法匹配 + isHttpUrlConnectionClass()
- `SinkHandler.java` — 添加 SSRF 检测
- `IastTransformer.java` — 添加路由
- `hook-rules.json` — 添加规则
- `mini-vuln-lab/VulnController.java` — 添加 `/ssrf/fetch` 接口

**验证：** mini-vuln-lab 调用 SSRF 接口，确认报告 vulnType = "SSRF"。

### C3: Path Traversal Sink（FileInputStream 构造函数）

| 步骤 | 内容 |
|:---|:---|
| C3.1 | SinkTransformer 添加 FileInputStream.<init>(String) 匹配 |
| C3.2 | SinkHandler 添加 onFileInputStreamCtorEnter()，vulnType = "PathTraversal" |
| C3.3 | IastTransformer 添加路由 |
| C3.4 | hook-rules.json + retransformClasses |

**技术挑战：**
- 构造函数插桩：在 `<init>` 的 RETURN 前注入回调（super() 之后）
- SinkTransformer.isTargetClass() 扩展：加入 java/io/FileInputStream

**修改文件：** 同 C2 模式（SinkTransformer、SinkHandler、IastTransformer、hook-rules.json、VulnController）

**验证：** mini-vuln-lab `/pathtraversal/read?file=C:\Windows\win.ini`，确认报告 PathTraversal。

### C4: PreparedStatement.setString Sanitizer

| 步骤 | 内容 |
|:---|:---|
| C4.1 | SanitizerTransformer 添加 PreparedStatement.setString(int,String) 匹配 |
| C4.2 | SanitizerHandler 添加 onSetStringExit() |
| C4.3 | 动态检测 PreparedStatement 实现类（类似 isStatementClass） |
| C4.4 | IastTransformer 添加路由 |

**技术挑战：**
- setString 的 void 返回，EXIT 插桩用 visitInsn(RETURN) 而非 ARETURN
- slot 布局：slot 0 = this, slot 1 = int index, slot 2 = String value；只传 value
- 动态检测：扫描类含 setString(int,String) 方法
- **已知限制：** removeTaint 是全局移除，如果同一污点值同时用于非 SQL 场景会漏报。C4 先按当前方式实现。

**修改文件：** SanitizerTransformer、SanitizerHandler、IastTransformer、hook-rules.json

**验证：** mini-vuln-lab `/sqli/safe` 不报 SQL 注入，`/sqli/statement` 仍报 SQL 注入。

### C5: ThreadPoolExecutor 跨线程传播

| 步骤 | 内容 |
|:---|:---|
| C5.1 | 新建 TaintRunnableWrapper（实现 Runnable），run() 中恢复污点后调用 delegate.run() |
| C5.2 | TaintContext 添加 restoreFromTransfer(TaintTransfer) 方法 |
| C5.3 | ThreadTransferHandler 添加 onThreadPoolExecuteEnter(Runnable)，返回包装后的 Runnable |
| C5.4 | ThreadTransferTransformer 添加 ThreadPoolExecutor.execute() 插桩：ENTER 时 wrapIfNeeded 替换 command |
| C5.5 | IastTransformer 添加路由，hook-rules.json 添加规则 |

**技术挑战：**
- 参数替换：ENTER 时 ALOAD 1 → wrapIfNeeded → ASTORE 1，替换局部变量中的 Runnable
- TaintRunnableWrapper 需 BootstrapClassLoader 可见（已通过 appendToBootstrapClassLoaderSearch 解决）
- 已提交未执行的任务：wrapper 中的污点数据会在 Worker 线程执行时消费，无需额外清理

**修改文件：**
- 新建 `TaintRunnableWrapper.java`（com.iast.demo.core 包）
- `TaintContext.java` — 添加 restoreFromTransfer()
- `ThreadTransferHandler.java` — 添加 wrapIfNeeded()
- `ThreadTransferTransformer.java` — 添加 ThreadPoolExecutor 插桩
- `IastTransformer.java` — 添加路由
- `hook-rules.json` — 添加规则 + retransformClasses
- `mini-vuln-lab/VulnController.java` — 添加 `/rce/threadpool` 接口

**验证：** mini-vuln-lab `/rce/threadpool?cmd=whoami`，确认跨线程池检测到命令注入。

## 关于 XSS 的已知限制

owasp-lab XSS 是前端场景（innerHTML/href/jsString），后端返回 JSON API。服务端 XSS Sink（PrintWriter.write）在 @ResponseBody 场景下由 Spring MVC 消息转换器内部调用，对学习型 IAST 而言过于深入。记录为已知限制。

## 验证总方案

1. 每个 C 步骤完成后在 mini-vuln-lab 验证
2. 全部完成后在 owasp-lab 做回归验证（命令注入 + SQL 注入 + SSRF）
3. 确保已有功能（B 阶段）不被破坏
