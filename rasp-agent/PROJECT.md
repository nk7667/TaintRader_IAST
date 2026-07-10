# rasp-agent 项目说明

基于 ASM 的轻量级 RASP Agent，从三个阶段的学习项目演进而来。当前处于 Step 2 完成状态。

## 技术栈

| 项 | 选型 |
|:---|:---|
| 字节码操作 | ASM 9.7.1 |
| 构建 | Maven + shade-plugin |
| JDK | 17 |
| 外部依赖 | 仅 ASM（SimpleJson 自实现，不引第三方 JSON 库） |
| Attach 方式 | premain + agentmain |
| 配置 | 外部 JSON 文件 + 热加载 |

## 项目结构

```
rasp-agent/
├── pom.xml
├── PROJECT.md                          ← 本文件
└── src/
    ├── main/
    │   ├── resources/
    │   │   └── rasp-rules.json         ← 规则配置（可热加载）
    │   └── java/com/rasp/
    │       ├── agent/
    │       │   ├── AgentMain.java      ← premain + agentmain + HTTP + 热加载线程
    │       │   └── StartTransformer.java ← 类名路由：按 className 分发到各 Hook
    │       ├── engine/
    │       │   ├── Rule.java           ← 规则接口（evaluate + updateFromConfig）
    │       │   ├── RuleResult.java     ← ALLOW / BLOCK / MONITOR
    │       │   ├── RuleEngine.java     ← 规则注册 + 遍历求值 + 阻断/监控
    │       │   ├── RuleConfigLoader.java ← JSON 加载 + lastModified 热加载
    │       │   └── SimpleJson.java     ← 极简 JSON 解析器（零依赖）
    │       ├── hooks/
    │       │   ├── ProcessBuilderTransformer.java  ← ASM: Hook start()
    │       │   ├── RuntimeExecTransformer.java    ← ASM: Hook exec() 6 重载
    │       │   └── DeserializationTransformer.java ← ASM: Hook readObject() 出口
    │       ├── rules/
    │       │   ├── CommandInjectionRule.java       ← 白名单 ping + 危险字符 ;|&
    │       │   └── DeserializationRule.java        ← 黑名单 6 类名
    │       └── RaspProtector.java      ← 检测入口（被 ASM 注入的代码调用）
    └── test/java/com/rasp/test/
        ├── TestApp.java                ← 命令执行 5 场景
        └── DeserializationTest.java    ← 反序列化 2 场景（字符串 + 黑名单）
```

## 分层架构

```
┌─────────────────────────────────┐
│  hooks/          ASM 层         │  ← 字节码注入（何时拦截、注入什么指令）
│  ProcessBuilderTransformer      │
│  RuntimeExecTransformer         │
│  DeserializationTransformer     │
└────────────┬────────────────────┘
             │ 调用 RaspProtector.checkXxx()
             ▼
┌─────────────────────────────────┐
│  RaspProtector  入口层          │  ← 委托给 RuleEngine
│  checkCommand()                 │
│  checkDeserialization()         │
└────────────┬────────────────────┘
             │ ruleEngine.check(eventType, payload)
             ▼
┌─────────────────────────────────┐
│  engine/        引擎层          │  ← 规则注册、遍历、阻断
│  RuleEngine + Rule + RuleResult │
│  RuleConfigLoader + SimpleJson  │
└────────────┬────────────────────┘
             │ rule.evaluate(payload)
             ▼
┌─────────────────────────────────┐
│  rules/         检测层          │  ← 具体检测逻辑
│  CommandInjectionRule           │
│  DeserializationRule            │
└─────────────────────────────────┘
```

新增漏洞类型只需在 hooks/ 和 rules/ 各加一个文件，在 StartTransformer 加一行路由，在 RaspProtector 加一个 checkXxx 方法和一行 register。

## 演进记录

### 阶段 1（javaagent-asm-lab-stage1）
- 在 ProcessBuilder.start() 入口注入 System.out.println("Agent loaded")
- 3 条指令，COMPUTE_FRAMES 自动处理栈映射帧

### 阶段 2（javaagent-asm-lab-stage2）
- 注入 RaspProtector.checkCommand() 调用
- 12 条指令（null 检查 + 条件跳转 + String.join）
- 解决 Bootstrap 可见性：appendToBootstrapClassLoaderSearch
- 动态开关：System.setProperty

### 阶段 3（javaagent-asm-lab-stage3）
- 新增 Runtime.exec() 6 个重载 Hook
- agentmain 动态 Attach
- HTTP 端点（/rasp/status、/rasp/toggle）
- visitFrame() 手动 vs COMPUTE_FRAMES 性能对比

### Step 1（rasp-agent）
- 重构为 rasp-agent 项目，按架构分层
- 新增反序列化 Hook：DeserializationTransformer + DeserializationRule
- Hook 点：ObjectInputStream.readObject() 出口（ARETURN 之前）
- 黑名单 6 个类名

### Step 2（当前）
- 规则引擎：RuleConfigLoader 从 JSON 加载规则参数
- CommandInjectionRule 和 DeserializationRule 支持 updateFromConfig()
- 热加载：后台线程每 10s 检查 lastModified
- HTTP 端点新增 /rasp/reload
- Rule 接口新增 updateFromConfig 默认方法
- 自实现 SimpleJson（120 行，零依赖）

## 踩坑记录

### Bootstrap ClassLoader 读不到资源文件
`RaspProtector.class.getClassLoader().getResourceAsStream()` 返回 null，因为 Bootstrap 加载的类 getClassLoader() 返回 null。

修复：`RuleConfigLoader.readFile()` 用 `Thread.currentThread().getContextClassLoader()` 兜底 `ClassLoader.getSystemClassLoader()`。

### Transformer 不能是匿名内部类
`appendToBootstrapClassLoaderSearch` 会把整个 Agent Jar 暴露给 Bootstrap。如果 Transformer 是匿名内部类（AgentMain$1），会同时存在于 Bootstrap 和 App ClassLoader，导致 IllegalAccessError。

修复：Transformer 必须用独立外部类。

## 构建和运行

```powershell
# 打包
cd rasp-agent
mvn clean package -DskipTests

# 运行
java -javaagent:target/rasp-agent-1.0-SNAPSHOT.jar -cp target/test-classes com.rasp.test.TestApp

# 自定义配置文件路径
java -Drasp.config.path=/path/to/rasp-rules.json -javaagent:target/rasp-agent-1.0-SNAPSHOT.jar -cp target/test-classes com.rasp.test.TestApp
```

HTTP 端点（默认端口 17777）：
- `GET  /rasp/status` — 查看防御状态
- `POST /rasp/toggle?enabled=false` — 切换防御
- `POST /rasp/reload` — 手动重载配置

## 待办（来自 rasp目标指引.MD）

| Step | 内容 | 状态 |
|:---|:---|:---|
| Step 1 | 反序列化 Hook | 已完成 |
| Step 2 | 规则引擎 JSON 配置 + 热加载 | 已完成 |
| Step 3 | 结构化告警日志（JSON 格式） | 待做 |
| Step 4 | HTTP 端点 Token 认证 | 待做 |
| Step 5 | 异常分类（攻击阻断 vs 内部异常） | 待做 |
| Step 6 | JNDI Hook | 待做 |
| Step 7 | 文件操作 Hook | 待做 |