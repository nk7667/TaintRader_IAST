package com.vuln.lab;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 最小漏洞靶场
 * 四个接口，覆盖命令注入和SQL注入：
 * 1. /rce/runtime?cmd=...      → Runtime.exec(String)
 * 2. /rce/ping?host=...        → "ping " + host → Runtime.exec(String)
 * 3. /sqli/statement?name=...  → Statement.executeQuery(sql)
 * 4. /sqli/safe?name=...       → PreparedStatement（安全写法，不应报漏洞）
 */
@RestController
public class VulnController {

    // ========================= 命令注入 =========================

    @GetMapping("/rce/runtime")
    public String runtimeExec(@RequestParam String cmd) {
        StringBuilder sb = new StringBuilder();
        try {
            Process p = Runtime.getRuntime().exec(cmd);
            BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append("\n");
            }
            reader.close();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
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
            while ((line = reader.readLine()) != null) {
                sb.append(line).append("\n");
            }
            reader.close();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
        return sb.toString();
    }

    // ========================= SQL 注入 =========================

    @GetMapping("/sqli/statement")
    public String sqliStatement(@RequestParam String name) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            Statement stmt = conn.createStatement();
            // 漏洞代码：直接拼接用户输入
            String sql = "SELECT * FROM users WHERE name = '" + name + "'";
            ResultSet rs = stmt.executeQuery(sql);
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id"))
                  .append(", name=").append(rs.getString("name"))
                  .append("\n");
            }
            rs.close();
            stmt.close();
            conn.close();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    @GetMapping("/sqli/safe")
    public String sqliSafe(@RequestParam String name) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            // 安全写法：参数化查询，不应报漏洞（B3 Sanitizer 阶段会处理）
            String sql = "SELECT * FROM users WHERE name = ?";
            java.sql.PreparedStatement pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, name);
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id"))
                  .append(", name=").append(rs.getString("name"))
                  .append("\n");
            }
            rs.close();
            pstmt.close();
            conn.close();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    @GetMapping("/sqli/safe-int")
    public String sqliSafeInt(@RequestParam String id) {
        StringBuilder sb = new StringBuilder();
        try {
            Connection conn = DriverManager.getConnection("jdbc:h2:mem:testdb", "sa", "");
            Statement stmt = conn.createStatement();
            // Sanitizer：Integer.parseInt 消除污点，后续拼接不应报漏洞
            int safeId = Integer.parseInt(id);
            String sql = "SELECT * FROM users WHERE id = " + safeId;
            ResultSet rs = stmt.executeQuery(sql);
            while (rs.next()) {
                sb.append("id=").append(rs.getInt("id"))
                  .append(", name=").append(rs.getString("name"))
                  .append("\n");
            }
            rs.close();
            stmt.close();
            conn.close();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
        return sb.length() > 0 ? sb.toString() : "No results";
    }

    // ========================= 跨线程命令注入 =========================

    @GetMapping("/rce/thread")
    public String rceThread(@RequestParam String cmd) throws Exception {
        StringBuilder sb = new StringBuilder();
        // 漏洞：在子线程里执行用户输入的命令
        Thread t = new Thread(() -> {
            try {
                Process p = Runtime.getRuntime().exec(cmd);
                BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line).append("\n");
                }
                reader.close();
            } catch (Exception e) {
                sb.append("Error: " + e.getMessage());
            }
        });
        t.start();
        t.join(5000);  // 等子线程完成
        return sb.length() > 0 ? sb.toString() : "No output (timeout)";
    }
}