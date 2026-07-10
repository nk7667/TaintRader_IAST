package com.vuln.lab;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/**
 * 最小命令执行漏洞靶场
 * 只有两个接口，链路极简：
 * 1. /rce/runtime?cmd=... → Runtime.exec(String)
 * 2. /rce/ping?host=...   → "ping " + host → Runtime.exec(String)
 */
@RestController
@RequestMapping("/rce")
public class RceController {

    @GetMapping("/runtime")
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

    @GetMapping("/ping")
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
}
