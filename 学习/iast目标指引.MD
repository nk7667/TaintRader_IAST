# IAST 学习目标指引

## 学习定位

IAST（交互式应用安全测试）是主攻方向。通过 RASP 项目已经掌握了 Java Agent + ASM 字节码插桩的基础能力，现在要把这些能力用到"漏洞发现"而非"攻击阻断"上。

**RASP vs IAST 一句话总结**：RASP 在危险函数处拦截攻击，IAST 在危险函数处追踪污点数据从哪来。底层技术栈（Agent + ASM）完全一样，核心差异是插桩的目标方法和运行时数据模型。

## 已具备的前置能力（来自 RASP 项目）

| 能力 | 掌握程度 | IAST 中的对应 |
|:---|:---|:---|
| Java Agent（premain/agentmain） | ✅ 熟练 | IAST Agent 入口完全一致 |
| ASM ClassVisitor/MethodVisitor | ✅ 熟练 | IAST 需要入口/出口双向插桩（enterXxx + leaveXxx） |
| COMPUTE_FRAMES 处理栈帧 | ✅ 熟练 | 直接复用 |
| Bootstrap ClassLoader 可见性 | ✅ 理解 | IAST 的 Source/Sink 类会遇到同样问题 |
| Transformer 独立外部类 | ✅ 理解 | 直接复用 |
| 规则引擎 + JSON 配置 | ✅ 实现 | IAST 的 Hook 规则更复杂（Source/Propagator/Sink 三类） |
| HTTP 端点 + 动态开关 | ✅ 实现 | IAST 管理端可复用 |

## IAST 核心概念

### 污点追踪模型

IAST 的核心是追踪"污点数据"从入口到危险函数的完整路径：

```
用户输入 → Source → Propagator → ... → Sink → 漏洞报告
(污点源)   (标记)   (传播)            (汇聚点)
```

**四种插桩点**：

| 类型 | 作用 | 典型目标方法 | 插桩时机 |
|:---|:---|:---|:---|
| **Http** | 标记请求边界（进入/离开 HTTP 请求） | Servlet.service() | 入口 + 出口 |
| **Source** | 标记污点源（用户可控输入） | HttpServletRequest.getParameter()、Spring MVC 参数绑定 | 出口（取返回值标记为污点） |
| **Propagator** | 传播污点标签 | String.concat()、StringBuilder.append()、URLDecoder.decode() | 入口 + 出口 |
| **Sink** | 检测污点是否到达危险函数 | Runtime.exec()、ProcessBuilder.start()、Statement.executeQuery() | 入口（检查参数是否为污点） |

### 与 RASP 的关键差异

| 维度 | RASP（已完成） | IAST（待实现） |
|:---|:---|:---|
| 核心目标 | 阻断攻击 | 发现漏洞 |
| 插桩点 | 主要是 Sink（危险函数入口） | Http + Source + Propagator + Sink 四类 |
| 运行时数据 | 无需跨方法追踪 | 需要线程级污点状态（ThreadLocal） |
| 检测方式 | 检查参数内容（黑名单/正则） | 检查参数来源（是否来自污点源） |
| 输出 | 阻断 + 日志 | 漏洞报告（含完整调用链） |
| 对业务影响 | 阻断请求 | 仅观察，不阻断 |

## 参考项目

| 项目 | 定位 | 学习侧重点 | 仓库 |
|:---|:---|:---|:---|
| javaweb-sec IAST 章节 | 原理理解 | Source/Propagator/Sink/Http 四类插桩点概念 | https://github.com/javaweb-sec/javaweb-sec（GitBook `java-iast/` 目录） |
| simpleIAST | 轻量级 IAST（工程参考） | 污点追踪引擎 + Web 管理界面 + 多中间件支持，源码约 2000 行 | https://github.com/keven1z/simpleIAST |
| DongTai-agent-java | 生产级 IAST 探针（定向查阅） | 分布式架构、策略引擎、性能优化 | https://github.com/HXSecurity/DongTai-agent-java |
| OpenRASP | 生产级 RASP（架构参照） | 架构设计思想（已在 RASP 项目中学习过） | https://github.com/baidu/openrasp |

> 学习方式与 RASP 一致：Demo 级项目理解原理，生产级项目定向查阅设计问题，不要求通读。
> simpleIAST 适合作为工程化蓝本，javaweb-sec 用来理解概念，DongTai 留到遇到设计问题时定向查阅。

## 学习路径

### 阶段 A：IAST 原理理解 + 最小 Demo

**目标**：理解 IAST 污点追踪的完整数据流，完成一个最小可运行 Demo，并明确真实靶场联调中的框架适配问题。

| Step | 任务 | 产出 |
|:---|:---|:---|
| A1 | 阅读原理：理解 Source/Propagator/Sink/Http 四类插桩点 | 博客 / 笔记 |
| A2 | 阅读 javaweb-sec 的 Handler 设计与 simpleIAST 的整体结构 | 代码走读笔记 |
| A3 | 基于 ASM 做出最小 IAST Demo：Http → Source → Propagator → Sink | `iast-demo-a` |
| A4 | 用正式靶场初次联调，识别真实框架适配缺口 | 联调记录 |

**阶段 A 完成标准**：

- [ ] 解释 Source → Propagator → Sink 的完整污点追踪链路
- [ ] 独立用 ASM 实现 Http / Source / Propagator / Sink 四类插桩点
- [ ] 用 ThreadLocal 维护请求级污点状态
- [ ] 说明 RASP 和 IAST 在同一 Sink 点（如 Runtime.exec）的不同检测逻辑
- [ ] 完成正式靶场接入，哪怕链路尚未完全打通，也能明确缺口位于 Source / Propagator / Sink 的哪一层

### 阶段 A+：学习版 IAST 闭环

**目标**：把当前 Demo 补成真正有学习价值的最小 IAST，能够在真实 Spring Boot 靶场中完成一条完整命令执行漏洞链路。

| Step | 任务 | 产出 |
|:---|:---|:---|
| A+1 | 把 Hook 点整理成规则化清单（而不是散落在 if/else 中） | Hook 规则表 / 配置类 |
| A+2 | 补 Spring MVC 参数绑定层 Source（不只停留在 Servlet/Tomcat 层） | Spring Source 适配 |
| A+3 | 完善 Propagator：`String.concat`、`StringBuilder.append`、`URLDecoder.decode` 等 | Propagator 规则集 |
| A+4 | 打通命令执行真实链路：`@RequestParam` → `decode` → 拼接 → `ProcessBuilder.start()` | 联调成功日志 |
| A+5 | 结构化漏洞报告：Source / Path / Sink / Request URI / 参数值 | `VulnerabilityReport` |
| A+6 | 增加最小 Sanitizer（先支持一个典型点即可） | Sanitizer 规则 |

**阶段 A+ 完成标准**：

- [ ] 扫描器与被扫描应用分离运行
- [ ] 在 Spring Boot 靶场中用 IAST 发现命令执行漏洞并输出结构化报告
- [ ] Source 不仅支持 Servlet `getParameter`，还支持 Spring MVC 参数绑定
- [ ] Propagator 至少覆盖字符串拼接和解码两类真实链路
- [ ] Sink 至少覆盖 `Runtime.exec` 与 `ProcessBuilder.start`
- [ ] 能解释当前学习版 IAST 的误报、漏报与适用边界

### 阶段 B：核心引擎完善

**目标**：在学习版 IAST 已经闭环的基础上，完善污点模型、报告能力与误报控制，而不是过早横向扩漏洞类型。

| Step | 任务 | 产出 |
|:---|:---|:---|
| B1 | 完善污点存储：对象级 + 字符串值级回退、调用链、请求上下文 | `TaintContext.java` |
| B2 | 完善报告对象：漏洞类型、Source、Propagation Path、Sink、HTTP 上下文 | `VulnerabilityReport.java` |
| B3 | 增加更多传播点：`new String`、常见编码/解码、集合传递等 | 更多 Propagator 规则 |
| B4 | 增加最小 Sanitizer 体系 | Sanitizer 规则 |
| B5 | 完善 Hook 规则管理方式 | 规则管理模块 |

**阶段 B 关注点**：

- 不是先追求漏洞种类多，而是先让学习版探针在真实框架里稳定工作
- 优先解决：框架适配、传播断链、误报/漏报、报告可读性

### 阶段 C：漏洞类型扩展

**目标**：在 Source / Propagator / Sink 框架稳定后，再扩展更多漏洞类型。

| Step | 任务 | 产出 |
|:---|:---|:---|
| C1 | SQL 注入 Sink（Statement / PreparedStatement） | SQL Injection Hook |
| C2 | 命令注入 Sink（Runtime.exec + ProcessBuilder.start） | Command Injection Hook |
| C3 | SSRF Sink（HttpURLConnection / HttpClient） | SSRF Hook |
| C4 | XSS Sink（响应输出类方法） | XSS Hook |
| C5 | 路径穿越 Sink（FileInputStream / FileOutputStream） | Path Traversal Hook |
| C6 | 反序列化 Sink（ObjectInputStream.readObject） | Deserialization Hook |

> 命令执行与 SQL 注入优先，其他漏洞类型在学习版闭环稳定后再扩。

### 阶段 D：质量优化（选做）

| Step | 任务 |
|:---|:---|
| D1 | 性能优化：高频传播点白名单 / 黑名单 |
| D2 | 误报控制：完善 Sanitizer 规则 |
| D3 | 管理端：漏洞列表 + 污点链可视化 |
| D4 | Agent 冲突检测 |
| D5 | 多线程 / 异步传播场景调研 |

## 当前项目的阶段判断

### 已完成或基本完成

- 阶段 A1：四类插桩点原理理解
- 阶段 A2：javaweb-sec / simpleIAST 参考阅读
- 阶段 A3：最小 IAST Demo 已搭起
- 阶段 A4：正式靶场已接入，并已定位到真实缺口在 Spring MVC Source 层

### 当前主线

当前主线不是继续横向扩展漏洞类型，而是进入 **阶段 A+**，优先把学习版 IAST 的最小闭环补齐。

## 技术约束

1. **保持 ASM 路线**：继续使用 ASM + COMPUTE_FRAMES
2. **最小依赖**：不引入重量级探针框架（Spring Boot 靶场除外）
3. **不阻断业务**：IAST 只观察，不抛 SecurityException
4. **线程安全**：污点状态用 ThreadLocal，不跨线程传播（学习版）
5. **先闭环再扩展**：优先打通真实靶场中的一条完整链路，再扩展更多漏洞类型

## 项目结构规划

```text
iast-agent/
├── pom.xml
└── src/main/java/com/iast/
    ├── agent/
    │   ├── IastAgentMain.java
    │   └── IastTransformer.java
    ├── core/
    │   ├── TaintContext.java
    │   ├── TaintTag.java
    │   ├── CallChain.java
    │   └── VulnerabilityReport.java
    ├── handler/
    │   ├── HttpHandler.java
    │   ├── SourceHandler.java
    │   ├── PropagatorHandler.java
    │   └── SinkHandler.java
    └── hooks/
        ├── HttpTransformer.java
        ├── SourceTransformer.java
        ├── PropagatorTransformer.java
        ├── SinkTransformer.java
        └── ...
```

## 最终学习目标

- [ ] 理解 IAST 为什么比 RASP 更复杂：复杂点不在 ASM，而在数据流追踪、框架适配、误报漏报控制和性能平衡
- [ ] 做出一个真正有学习价值的小型 IAST：能跑真实靶场、具备规则化 Hook、基础传播模型、至少两类 Sink、最小 Sanitizer 和结构化报告
- [ ] 能清楚说明学习版 IAST 与生产级 IAST（如 DongTai）的差距在哪里
