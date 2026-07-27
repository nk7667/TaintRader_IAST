package com.iast.demo.core;

import com.iast.demo.core.IastLogger;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 漏洞报告远程上报器
 *
 * 异步上报漏洞到 API Server，上报失败时 fallback 到 stdout。
 * 使用 LinkedBlockingQueue 缓冲，后台上报线程逐条发送。
 */
public class ReportUploader {

    private static final String DEFAULT_SERVER_URL = "http://localhost:8080";
    private static final int QUEUE_CAPACITY = 1000;

    private static volatile String serverUrl;
    private static volatile int projectId;
    private static volatile int agentId;
    private static volatile boolean enabled;
    private static final AtomicBoolean initialized = new AtomicBoolean(false);
    // 使用 ThreadLocal 而非全局静态变量：仅标记上传线程本身，
    // 避免上传线程执行 curl 时主线程（Tomcat 请求线程）的 sink handler 被错误短路
    private static final ThreadLocal<Boolean> uploading = new ThreadLocal<Boolean>() {
        @Override
        protected Boolean initialValue() {
            return Boolean.FALSE;
        }
    };

    /** SinkHandler 调用：检查当前线程是否在上报流程中，避免 IAST 拦截自身 HTTP 请求 */
    public static boolean isUploading() {
        return uploading.get();
    }

    private static final LinkedBlockingQueue<String> reportQueue = new LinkedBlockingQueue<String>(QUEUE_CAPACITY);
    private static volatile Thread uploadThread;

    public static void init() {
        serverUrl = System.getProperty("iast.server.url", DEFAULT_SERVER_URL);
        projectId = Integer.getInteger("iast.project.id", 1);
        enabled = Boolean.parseBoolean(System.getProperty("iast.server.enabled", "false"));

        if (!enabled) {
            IastLogger.info("[IAST] 远程上报已禁用 (设置 -Diast.server.enabled=true 启用)");
            return;
        }

        if (isLinuxLike() && isLoopbackServerUrl(serverUrl)) {
            IastLogger.warn("[IAST] 当前运行在 Linux/WSL，iast.server.url 仍指向 localhost/127.0.0.1，若 Server 跑在 Windows 宿主机上将无法注册: " + serverUrl);
        }

        if (initialized.compareAndSet(false, true)) {
            // 启动后台上报线程
            uploadThread = new Thread(new UploadWorker(), "iast-upload-thread");
            uploadThread.setDaemon(true);
            uploadThread.start();
            IastLogger.info("[IAST] 远程上报已启动, server=" + serverUrl + ", projectId=" + projectId);
        }
    }

    public static boolean isEnabled() {
        return enabled;
    }

    public static void setAgentId(int id) {
        agentId = id;
    }

    public static int getAgentId() {
        return agentId;
    }

    public static int getProjectId() {
        return projectId;
    }

    /**
     * 异步上报漏洞报告
     */
    public static void upload(String jsonReport) {
        if (!enabled) return;

        boolean offered = reportQueue.offer(jsonReport);
        if (!offered) {
            IastLogger.warn("[IAST] 上报队列已满，丢弃报告");
        }
    }

    /**
     * 注册 Agent 到 Server
     */
    public static void registerAgent(String appName, String hostname, int pid) {
        if (!enabled) return;

        String registerUrl = serverUrl + "/api/agent/register";
        try {
            String json = String.format(
                "{\"project_id\":%d,\"app_name\":\"%s\",\"hostname\":\"%s\",\"pid\":%d}",
                projectId, appName, hostname, pid
            );
            IastLogger.info("[IAST] 注册 Agent -> url=" + registerUrl + ", projectId=" + projectId + ", appName=" + appName + ", hostname=" + hostname + ", pid=" + pid);
            String response = httpPost(registerUrl, json);
            // 解析 agent_id
            if (response != null && response.contains("\"agent_id\"")) {
                // 简单解析: "agent_id":123
                int idx = response.indexOf("\"agent_id\"");
                if (idx >= 0) {
                    String sub = response.substring(idx);
                    int colon = sub.indexOf(':');
                    int comma = sub.indexOf(',', colon);
                    int brace = sub.indexOf('}', colon);
                    int end = (comma > 0 && (brace < 0 || comma < brace)) ? comma : brace;
                    if (colon > 0 && end > colon) {
                        String idStr = sub.substring(colon + 1, end).trim();
                        agentId = Integer.parseInt(idStr);
                        IastLogger.info("[IAST] Agent 注册成功, agentId=" + agentId);
                    }
                }
            }
        } catch (Exception e) {
            IastLogger.warn("[IAST] Agent 注册失败, url=" + registerUrl + ", error=" + e.getMessage());
        }
    }

    /**
     * 发送心跳
     */
    public static void sendHeartbeat() {
        if (!enabled || agentId == 0) return;

        String heartbeatUrl = serverUrl + "/api/agent/heartbeat";
        try {
            String json = String.format("{\"agent_id\":%d,\"active_requests\":0}", agentId);
            IastLogger.debug("[IAST] 发送心跳 -> url=" + heartbeatUrl + ", agentId=" + agentId);
            httpPost(heartbeatUrl, json);
        } catch (Exception e) {
            IastLogger.debug("[IAST] 心跳发送失败, url=" + heartbeatUrl + ", error=" + e.getMessage());
        }
    }

    // ========================= 内部实现 =========================

    /**
     * 根据操作系统返回 curl 命令名：Windows 返回 "curl.exe"，其他系统返回 "curl"
     */
    private static String getCurlCommand() {
        String os = System.getProperty("os.name", "").toLowerCase();
        return os.contains("win") ? "curl.exe" : "curl";
    }

    /**
     * 使用 curl 命令发送 HTTP POST，完全绕开 Java 网络栈的 IAST 插桩
     */
    private static String httpPost(String urlStr, String jsonBody) {
        uploading.set(true);
        java.io.File tmpFile = null;
        try {
            tmpFile = java.io.File.createTempFile("iast-report", ".json");
            java.io.FileOutputStream fos = new java.io.FileOutputStream(tmpFile);
            fos.write(jsonBody.getBytes(StandardCharsets.UTF_8));
            fos.close();

            String curlCommand = getCurlCommand();
            ProcessBuilder pb = new ProcessBuilder(curlCommand, "-sS", "-X", "POST",
                    "-H", "Content-Type: application/json; charset=UTF-8",
                    "-d", "@" + tmpFile.getAbsolutePath(),
                    urlStr);
            pb.redirectErrorStream(true);

            IastLogger.info("[IAST] HTTP POST -> curl=" + curlCommand + ", url=" + urlStr + ", bodyBytes=" + jsonBody.getBytes(StandardCharsets.UTF_8).length + ", tmpFile=" + tmpFile.getAbsolutePath());
            Process p = pb.start();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            java.io.InputStream is = p.getInputStream();
            byte[] resp = new byte[2048];
            int readLen;
            while ((readLen = is.read(resp)) != -1) {
                baos.write(resp, 0, readLen);
            }
            int exitCode = p.waitFor();
            is.close();

            String response = new String(baos.toByteArray(), StandardCharsets.UTF_8);
            IastLogger.warn("[IAST] curl exit=" + exitCode + ", response=" + abbreviate(response, 800));
            if (response.isEmpty()) {
                return null;
            }
            return response;
        } catch (Exception e) {
            IastLogger.warn("[IAST] HTTP POST 失败: url=" + urlStr + ", error=" + e.getClass().getSimpleName() + ": " + e.getMessage());
            return null;
        } finally {
            if (tmpFile != null) tmpFile.delete();
            uploading.set(false);
        }
    }

    private static boolean isLinuxLike() {
        String os = System.getProperty("os.name", "").toLowerCase();
        return os.contains("linux") || os.contains("mac");
    }

    private static boolean isLoopbackServerUrl(String url) {
        return url != null && (url.contains("://localhost") || url.contains("://127.0.0.1"));
    }

    private static String abbreviate(String value, int maxLen) {
        if (value == null) return "null";
        if (value.length() <= maxLen) return value;
        return value.substring(0, maxLen) + "...(truncated)";
    }

    static class UploadWorker implements Runnable {
        @Override
        public void run() {
            // 清除 IAST 请求上下文，避免 Agent 自身的 HTTP 请求被 Sink 拦截
            TaintContext.leaveRequest();
            while (true) {
                try {
                    String json = reportQueue.take();
                    String response = httpPost(serverUrl + "/api/vuln/report", json);
                    if (response == null) {
                        IastLogger.warn("[IAST] 漏洞上报失败, fallback 到 stdout");
                        System.out.println("[IAST] FALLBACK: " + json);
                    } else {
                        IastLogger.debug("[IAST] 漏洞上报成功: " + response);
                    }
                } catch (InterruptedException e) {
                    break;
                } catch (Exception e) {
                    IastLogger.warn("[IAST] 上报线程异常: " + e.getMessage());
                }
            }
        }
    }
}
