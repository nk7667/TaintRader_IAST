# TaintRadar IAST — OWASP Benchmark 评测环境

## 项目结构

```
iast/
├── iast-demo-a/          # IAST Agent（Java Agent，字节码插桩）
├── iast-server/          # IAST Server（Go，接收 Agent 上报的漏洞）
├── iast-web/             # IAST Web 前端（React + Vite）
├── BenchmarkJava/        # OWASP Benchmark 被测应用
├── start-benchmark.ps1   # 一键启动脚本
├── benchmark-evaluate.py # 评测脚本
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

### 构建 Benchmark（含数据库路径自动配置）

```powershell
cd BenchmarkJava/BenchmarkJava-master
mvn clean package -DskipTests
```

构建过程中 Maven 资源过滤会自动将 `${project.build.directory}` 替换为实际路径。

## 启动

### 方式一：一键启动（推荐）

```powershell
.\start-benchmark.ps1
```

脚本自动执行以下步骤：
1. 停止所有 Java 进程
2. 清理残留文件（DB 锁文件、旧 WAR 等）
3. 启动 IAST Server（端口 18080）
4. 启动 Tomcat + IAST Agent（Cargo 插件，端口 8443）
5. 等待 Benchmark 初始化完成（约 200 秒）
6. 验证 `BenchmarkTest00024` 返回 HTTP 200

启动成功后会显示：

```
=== All services ready ===
  IAST Server:  http://127.0.0.1:18080
  Benchmark:    https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00024
```

### 方式二：分步启动

```powershell
# 1. 启动 IAST Server
cd iast-server
$env:SERVER_PORT="18080"
.\server.exe

# 2. 启动 Benchmark（另一个终端）
cd BenchmarkJava/BenchmarkJava-master
$env:JAVA_HOME="D:\your-jdk\jdk-17"
mvn cargo:run -Pdeploy
```

## 运行评测

确保所有服务启动后，执行：

```powershell
python benchmark-evaluate.py --run-id manual --categories sqli --timeout 15 --interval 0.05 --wait 8
```

参数说明：
| 参数 | 说明 |
|------|------|
| `--run-id` | 评测批次标识 |
| `--categories` | 评测类别（sqli / cmdi / all） |
| `--timeout` | 单个请求超时（秒） |
| `--interval` | 请求间隔（秒） |
| `--wait` | 评测前等待时间（秒） |

## 常见问题

### Benchmark 返回 404

等待 Benchmark 初始化完成。Spring + Hibernate 初始化约需 200 秒。可查看日志确认：

```powershell
Get-Content BenchmarkJava/BenchmarkJava-master/target/log/cargo-output.log -Tail 20
```

### 数据库锁冲突

```powershell
taskkill /F /IM java.exe
Remove-Item BenchmarkJava/BenchmarkJava-master/target/tomcat9x/benchmarkDataBase.lck -Force
```

### 端口冲突

确保以下端口未被占用：
- `18080` — IAST Server
- `8443` — Tomcat (HTTPS)
