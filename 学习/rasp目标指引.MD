# RASP 项目目标指引

## 项目定位

基于 ASM 的轻量级 RASP Agent，从三个阶段的学习项目演进而来。目标不是做到生产级完备，而是掌握 RASP 核心原理和 ASM 插桩能力，为后续 IAST 学习打好基础。

## 已完成进度

### 学习阶段（javaagent-asm-lab）

| 阶段 | 主题 | 关键产出 | 博客 |
|:---|:---|:---|:---|
| 阶段 1 | ASM 核心 API：Visitor 模式实战 | 类访问者 + ProcessBuilder.start() 入口日志 | ✅ |
| 阶段 2 | 方法插桩 + 检测逻辑注入 | RaspProtector.checkCommand() + Bootstrap 可见性解决 | ✅ |
| 阶段 3 | Runtime Hook + agentmain + HTTP 热开关 | Runtime.exec() 6 重载 + 动态 Attach + HTTP 端点 | ✅ |

### rasp-agent 项目

| Step | 任务 | 状态 | 关键文件 |
|:---|:---|:---|:---|
| Step 1 | 反序列化 Hook（readObject + resolveClass 双重拦截） | ✅ 已完成 | DeserializationTransformer.java, DeserializationRule.java |
| Step 2 | 规则引擎（JSON 配置 + 热加载） | ✅ 已完成 | RuleEngine.java, RuleConfigLoader.java, SimpleJson.java, rasp-rules.json |
| 绕过防护 | 表达式引擎 Hook（ScriptEngine.eval） | ✅ 已完成 | ExpressionEngineTransformer.java, ExpressionInjectionRule.java |
| 绕过防护 | Class.forName Hook（动态加载危险类） | ✅ 已完成 | ClassLoaderTransformer.java, ClassLoaderRule.java |
| 绕过防护 | Thread.start 监控 | ✅ 已完成 | ThreadStartTransformer.java, ThreadMonitorRule.java |
| 绕过防护 | 命令执行 Hook 兜底降级 | ✅ 已完成 | RaspProtector.java（try-catch 包裹所有 checkXxx） |

### 当前代码规模

```
hooks/     6 个 Transformer（ProcessBuilder, RuntimeExec, Deserialization, ExpressionEngine, ClassLoader, ThreadStart）
rules/     5 个 Rule（CommandInjection, Deserialization, ExpressionInjection, ClassLoader, ThreadMonitor）
engine/    5 个文件（Rule, RuleResult, RuleEngine, RuleConfigLoader, SimpleJson）
agent/     2 个文件（AgentMain, StartTransformer）
test/      3 个文件（TestApp, DeserializationTest, AntiBypassTest）
```

## 待完成 Step

| Step | 任务 | 类型 | 预计代码量 | 状态 |
|:---|:---|:---|:---|:---|
| Step 3 | 结构化告警 + 异常分类（JSON 日志 + 区分攻击阻断/内部异常） | 功能扩展 | ~110 行 | 未开始 |
| Step 4 | HTTP 端点增加 Token 认证 | 质量优化 | ~50 行 | 未开始 |
| Step 5 | 增加 JNDI Hook | 功能扩展 | ~100 行 | 未开始 |
| Step 6 | 增加 SSRF Hook（HttpURLConnection + HttpClient） | 功能扩展 | ~120 行 | 未开始 |
| Step 7 | 增加文件操作 Hook（路径穿越） | 功能扩展 | ~100 行 | 未开始 |
| Step 8 | 性能保护（检测逻辑超过 50ms 跳过 + 慢日志） | 质量优化 | ~40 行 | 未开始 |
| Step 9 | Agent 冲突检测 | 质量优化 | ~30 行 | 未开始 |
| Step 10 | 灰度开关（按应用名/IP/环境变量启用） | 质量优化 | ~40 行 | 未开始 |

> Step 3 合并了原 Step 3（结构化告警）和异常分类，因为 JSON 日志的字段设计依赖事件分类体系，拆开做会导致日志格式改两次。
> 依赖链：Step 3 是所有后续 Hook（Step 5/6）和监控（Step 7）的基础——先做完日志体系，再扩展 Hook 和优化。

## 预留（P2/P3，本期不做）

- SQL 注入 Hook — Hook Statement.executeQuery()
- 表达式注入 Hook（SpEL/OGNL/MVEL）
- XXE Hook — Hook DocumentBuilder.parse() / SAXParser.parse()
- 内存马 Hook — Hook Filter/Servlet 动态注册
- 模板注入 Hook — Hook Velocity.evaluate() / Freemarker.process()
- NoSQL 注入 Hook — Hook MongoCollection.find()
- LDAP 注入 Hook — Hook DirContext.search()

## 技术约束

1. **增量修改**：基于已有代码做增量修改，不推翻重来
2. **保持 ASM 路线**：继续使用 ASM + COMPUTE_FRAMES，不引入其他字节码库
3. **最小依赖**：不引入非必要的第三方依赖（SimpleJson 自实现，零依赖）
4. **向后兼容**：新增功能不影响已有 Hook 的正常工作
5. **保持可验证**：每一步完成后，给出验证方法

## 成功标准

当你完成所有 Step 后，Agent 应该具备：

- 能检测并阻断反序列化、JNDI、文件操作三类新增攻击
- 危险字符规则从外部 JSON 文件加载，修改后无需重启 Agent
- 阻断事件输出为结构化 JSON 日志
- HTTP 端点有简单认证，不暴露给公网
- 攻击阻断和系统异常在日志中可区分
- 检测逻辑执行超过 50ms 时自动跳过（保护业务）
- 所有新增功能不破坏已有的命令执行 Hook

## 与 IAST 的关系

RASP 项目是 IAST 学习的前置技能训练：

| 能力 | RASP 中已掌握 | IAST 中如何复用 |
|:---|:---|:---|
| Java Agent（premain/agentmain） | ✅ | IAST Agent 同样基于此机制 |
| ASM ClassVisitor/MethodVisitor | ✅ | IAST 需要更细粒度的入口/出口插桩 |
| COMPUTE_FRAMES 处理栈帧 | ✅ | 直接复用 |
| Bootstrap ClassLoader 可见性 | ✅ | IAST 的 Source/Sink 类同样会遇到 |
| Transformer 独立外部类 | ✅ | 直接复用 |
| 规则引擎架构 | ✅ | IAST 的规则更复杂（Source/Propagator/Sink 分类），但架构可复用 |
| HTTP 端点 + 动态开关 | ✅ | IAST 的管理端需要类似能力 |

**RASP 和 IAST 的核心区别**：RASP 在 Sink 点阻断攻击（检测 → 抛异常），IAST 在 Sink 点发现漏洞（污点追踪 → 上报），不阻断业务。
