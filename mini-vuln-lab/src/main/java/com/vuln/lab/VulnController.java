package com.vuln.lab;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

@RestController
@RequestMapping("/lab")
public class VulnController {

    // ========================= 命令注入 =========================

    @GetMapping("/rce/runtime")
    public String runtimeExec(@RequestParam String cmd) {
        StringBuilder sb = new StringBuilder();
        try {
            Process p = Runtime.getRuntime().exec(cmd);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.toString();
    }

    @GetMapping("/rce/ping")
    public String pingHost(@RequestParam String host) {
        StringBuilder sb = new StringBuilder();
        try {
            String command = "ping -n 1 " + host;
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.toString();
    }

    @GetMapping("/rce/format")
    public String rceFormat(@RequestParam String cmd) {
        try {
            String command = String.format("cmd /c %s", cmd);
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/replace")
    public String rceReplace(@RequestParam String cmd) {
        try {
            String command = "cmd /c __PLACEHOLDER__".replace("__PLACEHOLDER__", cmd);
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/substring")
    public String rceSubstring(@RequestParam String cmd) {
        try {
            String command = ("xx" + cmd).substring(2);
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/lower")
    public String rceLower(@RequestParam String cmd) {
        try {
            String command = cmd.toLowerCase();
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/valueof")
    public String rceValueOf(@RequestParam String cmd) {
        try {
            String command = String.valueOf(cmd);
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @PostMapping("/rce/body")
    public String rceBody(@RequestBody byte[] body) {
        try {
            String cmd = new String(body, StandardCharsets.UTF_8).trim();
            Process p = Runtime.getRuntime().exec(cmd);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/decode")
    public String rceDecode(@RequestParam String cmd) {
        try {
            String decoded = URLDecoder.decode(cmd, "UTF-8");
            Process p = Runtime.getRuntime().exec(decoded);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    // ========================= SQL 注入 =========================

    @GetMapping("/sqli/statement")
    public String sqliStatement(@RequestParam String name) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            Statement stmt = conn.createStatement();
            String sql = "SELECT * FROM users WHERE name = '" + name + "'";
            ResultSet rs = stmt.executeQuery(sql);
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id")).append(", name=").append(rs.getString("name")).append("\n");
            }
            rs.close(); stmt.close(); conn.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    @GetMapping("/sqli/safe")
    public String sqliSafe(@RequestParam String name) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            String sql = "SELECT * FROM users WHERE name = ?";
            java.sql.PreparedStatement pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, name);
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id")).append(", name=").append(rs.getString("name")).append("\n");
            }
            rs.close(); pstmt.close(); conn.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    @GetMapping("/sqli/safe-int")
    public String sqliSafeInt(@RequestParam String id) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            Statement stmt = conn.createStatement();
            int safeId = Integer.parseInt(id);
            String sql = "SELECT * FROM users WHERE id = " + safeId;
            ResultSet rs = stmt.executeQuery(sql);
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id")).append(", name=").append(rs.getString("name")).append("\n");
            }
            rs.close(); stmt.close(); conn.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    // ========================= 跨线程命令注入 =========================

    @GetMapping("/rce/thread")
    public String rceThread(@RequestParam String cmd) throws Exception {
        StringBuilder sb = new StringBuilder();
        Thread t = new Thread(() -> {
            try {
                Process p = Runtime.getRuntime().exec(cmd);
                BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
                reader.close();
            } catch (Exception e) { sb.append("Error: " + e.getMessage()); }
        });
        t.start();
        t.join(5000);
        return sb.length() > 0 ? sb.toString() : "No output (timeout)";
    }

    // ========================= C2: SSRF =========================

    @GetMapping("/ssrf/fetch")
    public String ssrfFetch(@RequestParam String url) {
        StringBuilder sb = new StringBuilder();
        try {
            URL u = new URL(url);
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.connect();
            int code = conn.getResponseCode();
            sb.append("Status: ").append(code);
            BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null && sb.length() < 500) { sb.append(line).append("\n"); }
            reader.close();
            conn.disconnect();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.toString();
    }

    // ========================= C3: Path Traversal =========================

    @GetMapping("/pathtraversal/read")
    public String pathTraversalRead(@RequestParam String file) {
        StringBuilder sb = new StringBuilder();
        try {
            FileInputStream fis = new FileInputStream(file);
            BufferedReader reader = new BufferedReader(new InputStreamReader(fis));
            String line;
            while ((line = reader.readLine()) != null && sb.length() < 500) { sb.append(line).append("\n"); }
            reader.close();
        } catch (Exception e) { return "Error: " + e.getMessage(); }
        return sb.length() > 0 ? sb.toString() : "Empty file";
    }

    // ========================= C5: ThreadPoolExecutor 跨线程 =========================

    @GetMapping("/rce/threadpool")
    public String rceThreadPool(@RequestParam String cmd) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(1);
        StringBuilder sb = new StringBuilder();
        Future<?> future = executor.submit(() -> {
            try {
                Process p = Runtime.getRuntime().exec(cmd);
                BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
                reader.close();
            } catch (Exception e) { sb.append("Error: " + e.getMessage()); }
        });
        future.get(5000, TimeUnit.MILLISECONDS);
        executor.shutdown();
        return sb.length() > 0 ? sb.toString() : "No output (timeout)";
    }

    @GetMapping("/rce/trim")
    public String rceTrim(@RequestParam String cmd) {
        try {
            String command = cmd.trim();
            Process p = Runtime.getRuntime().exec(command);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/split")
    public String rceSplit(@RequestParam String cmd) {
        try {
            // cmd="whoami;id" → split后取第一段执行
            String[] parts = cmd.split(";");
            Process p = Runtime.getRuntime().exec(parts[0]);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/rce/header")
    public String rceHeader(@RequestHeader("X-Cmd") String cmd) {
        try {
            Process p = Runtime.getRuntime().exec(cmd);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { sb.append(line).append("\n"); }
            reader.close();
            return sb.toString();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    // ========================= 反序列化 =========================

    @GetMapping("/deserialize/basic")
    public String deserializeBasic(@RequestParam String data) {
        try {
            // 将污点数据(base64)解码后反序列化 — 应被检出
            byte[] bytes = java.util.Base64.getDecoder().decode(data);
            ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
            Object obj = ois.readObject();
            ois.close();
            return "Deserialized: " + obj.getClass().getName();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    @GetMapping("/deserialize/safe")
    public String deserializeSafe() {
        try {
            // 内部生成数据反序列化 — 不应误报
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(baos);
            oos.writeObject("safe-data");
            oos.close();
            byte[] bytes = baos.toByteArray();
            ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
            Object obj = ois.readObject();
            ois.close();
            return "Deserialized: " + obj;
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    // ========================= 统计端点 =========================

    @GetMapping("/stats")
    public String stats() {
        return "{\"endpoints\": 18, \"vulnTypes\": [\"CommandInjection\", \"SqlInjection\", \"SSRF\", \"PathTraversal\", \"Deserialization\"]}";
    }
}
