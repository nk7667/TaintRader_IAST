# TaintRadar IAST

这是 TaintRadar 的公开代码仓库，保留 IAST 的三个核心模块：Agent、Server、Web。

## 项目结构

```text
iast/
├── iast-demo-a/         # IAST Agent（Java Agent，ASM 字节码插桩与污点追踪）
├── iast-server/         # IAST Server（Go，接收上报、去重存库、提供 API）
├── iast-web/            # IAST Web（React + Vite，漏洞列表、详情、统计面板）
├── start-benchmark.ps1  # 一键启动脚本（需替换本机路径和被测项目）
└── README.md
```

## 前置条件

| 依赖 | 版本要求 | 说明 |
|------|---------|------|
| JDK | 17+ | 编译和运行 Benchmark / IAST Agent |
| Maven | 3.6+ | 构建 Java 项目 |
| Go | 1.21+ | 编译 IAST Server（如需修改） |
| Python | 3.9+ | 运行评测脚本 |

## 配置方法

### 1. 配置 `start-benchmark.ps1` 中的路径

打开 `start-benchmark.ps1`，修改以下变量为你本机的实际路径：

```powershell
$ROOT    = "D:\your-path\iast"                        # 项目根目录
$JDK17   = "D:\your-jdk\jdk-17"                       # JDK 17 安装目录
```

其他路径会根据 `$ROOT` 自动推导，无需修改。

### 2. 配置 `pom.xml` 中的 IAST Agent 路径

打开 `BenchmarkJava/BenchmarkJava-master/pom.xml`，找到 `<iast.agent.path>` 属性（约 1279 行），改为你本机 IAST Agent JAR 的路径：

```xml
<iast.agent.path>D:/your-path/iast/iast-demo-a/target/iast-demo-1.0-SNAPSHOT.jar</iast.agent.path>
```

### 3. 数据库路径（自动，无需手动配置）

所有 HSQLDB 数据库路径使用 Maven 变量 `${project.build.directory}`，构建时自动展开为 `<项目目录>/target/tomcat9x/benchmarkDataBase`。无需手动修改 `hibernate.cfg.xml`、`context.xml`、`server.xml` 等配置文件。

## 构建

### 构建 IAST Agent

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
.\start-benchmark.ps1
```

使用前请先修改 [start-benchmark.ps1](file:///d:/download/traeproject/trae_projects/iast/start-benchmark.ps1) 中的本机配置，至少包括：
- `$ROOT`：你的项目根目录
- `$JDK17`：你的 JDK 17 安装目录
- `$BENCHMARK` / 启动命令：替换成你自己的被测项目，而不是脚本中默认的本地 Benchmark 示例

脚本会自动完成：
1. 停止已有 Java 进程
2. 清理残留文件
3. 启动 IAST Server
4. 启动被测 Java 应用并挂载 Agent
5. 等待应用初始化并做一次连通性校验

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
