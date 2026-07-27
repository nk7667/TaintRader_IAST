# TaintRadar IAST

这是 TaintRadar 的公开代码仓库，保留 IAST 的三个核心模块：Agent、Server、Web。

## 项目结构

```text
iast/
├── iast-demo-a/  # IAST Agent（Java Agent，ASM 字节码插桩与污点追踪）
├── iast-server/  # IAST Server（Go，接收上报、去重存库、提供 API）
├── iast-web/     # IAST Web（React + Vite，漏洞列表、详情、统计面板）
└── README.md
```

## 模块说明

### `iast-demo-a`

Java Agent 主程序，负责：
- HTTP / Source / Propagator / Sanitizer / Sink 五类插桩点
- `TaintContext` 污点状态管理
- 漏洞构造与异步上报

构建方式：

```powershell
cd iast-demo-a
mvn clean package -DskipTests
```

### `iast-server`

Go 后端服务，负责：
- Agent 注册与心跳
- 漏洞上报接收
- SQLite 存储与去重
- Dashboard 所需查询接口

启动方式：

```powershell
cd iast-server
go run ./cmd/server
```

默认监听端口可通过环境变量 `SERVER_PORT` 指定。

### `iast-web`

前端控制台，负责：
- Dashboard 统计面板
- 漏洞列表与详情页
- Agent / 项目管理页面

启动方式：

```powershell
cd iast-web
npm install
npm run dev
```

## 前置条件

| 依赖 | 版本要求 | 说明 |
|------|---------|------|
| JDK | 17+ | 构建和运行 Agent |
| Maven | 3.6+ | 构建 Java 项目 |
| Go | 1.21+ | 运行 Server |
| Node.js | 18+ | 运行前端 |
| npm | 9+ | 安装前端依赖 |

## 启动

### 方式一：一键启动

公开仓库保留了一键启动入口：

```powershell
./run-lab.bat
```

使用前需要先把脚本里的本地路径替换成你自己的环境，尤其是：
- IAST Agent JAR 路径
- 被测项目 JAR 路径
- `-Diast.server.url` 指向的 Server 地址

当前脚本中的被测应用是本地演示用的 `mini-vuln-lab`。如果你要接入自己的项目，需要把它替换成你自己的被测应用启动命令。

### 方式二：分步启动

1. 构建并准备 `iast-demo-a`
2. 启动 `iast-server`
3. 启动 `iast-web`
4. 将 Agent 以 `-javaagent` 方式挂载到目标 Java 应用

## 说明

公开仓库不包含以下内容：
- 博客与学习笔记
- 本地评测脚本
- Benchmark 靶场与临时数据库
- 工作区规划文档与调试文件
