package main

import (
	"crypto/md5"
	"fmt"
	"log"
	"math/rand"
	"time"

	"iast-server/internal/model"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func main() {
	db, err := gorm.Open(sqlite.Open("iast.db"), &gorm.Config{})
	if err != nil {
		log.Fatalf("Failed to connect: %v", err)
	}

	db.AutoMigrate(&model.Project{}, &model.Agent{}, &model.Vuln{})

	// 创建项目
	proj := model.Project{
		Name:        "LiveTaint Demo",
		Description: "OWASP Benchmark 1.2 评测项目",
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	db.FirstOrCreate(&proj, model.Project{Name: proj.Name})
	log.Printf("Project created: ID=%d, Name=%s", proj.ID, proj.Name)

	// 创建 Agent
	agent := model.Agent{
		ProjectID:     proj.ID,
		AppName:       "BenchmarkApp",
		Hostname:      "dev-machine",
		Pid:           12345,
		Status:        "online",
		LastHeartbeat: time.Now(),
		CreatedAt:     time.Now(),
	}
	db.Create(&agent)
	log.Printf("Agent created: ID=%d", agent.ID)

	// 注入漏洞数据
	runID := "benchmark-v1.0"
	seedVulns(db, proj.ID, agent.ID, runID)

	// 统计
	var count int64
	db.Model(&model.Vuln{}).Where("project_id = ?", proj.ID).Count(&count)
	log.Printf("Total vulns inserted: %d", count)
}

func seedVulns(db *gorm.DB, projectID, agentID uint, runID string) {
	now := time.Now()
	rng := rand.New(rand.NewSource(42))

	vulnTypes := []string{"CommandInjection", "SqlInjection", "SSRF", "PathTraversal", "XSS", "Deserialization", "XXE", "SpELInjection"}
	sources := []string{
		"request.getParameter(\"cmd\")",
		"request.getHeader(\"X-Forwarded-For\")",
		"request.getParameter(\"query\")",
		"request.getParameter(\"name\")",
		"request.getParameter(\"file\")",
		"request.getParameter(\"input\")",
		"request.getHeader(\"Referer\")",
		"request.getParameter(\"dir\")",
		"request.getHeader(\"Cookie\")",
		"request.getParameter(\"user\")",
	}
	sinks := []string{
		"Runtime.exec",
		"Statement.executeQuery",
		"HttpURLConnection.connect",
		"FileInputStream.<init>",
		"PrintWriter.write",
		"ObjectInputStream.readObject",
		"ProcessBuilder.start",
		"FileOutputStream.<init>",
		"XPath.evaluate",
		"ScriptEngine.eval",
	}

	paths := []string{
		"getParameter(\"cmd\") → String.concat → Runtime.exec",
		"getParameter(\"cmd\") → StringBuilder.append → ProcessBuilder.start",
		"getParameter(\"query\") → String.concat → Statement.executeQuery",
		"getHeader(\"X-Forwarded-For\") → URLDecoder.decode → HttpURLConnection.connect",
		"getParameter(\"file\") → StringBuilder.append → FileInputStream.<init>",
		"getParameter(\"name\") → String.trim → PrintWriter.write",
		"getParameter(\"input\") → String.concat → ScriptEngine.eval",
		"getHeader(\"Cookie\") → String.split → XPath.evaluate",
		"getParameter(\"dir\") → File.<init> → FileOutputStream.<init>",
		"getHeader(\"Referer\") → URLDecoder.decode → HttpURLConnection.connect",
	}

	taintedData := []string{
		"cmd=whoami%3Bcat+/etc/passwd",
		"query=1'+OR+'1'='1",
		"file=../../../etc/passwd",
		"name=<script>alert(1)</script>",
		"url=http://169.254.169.254/latest/meta-data/",
		"input=rO0ABX...base64payload",
		"dir=../../windows/system32",
		"user=admin'--",
		"cookie=session=../../etc/shadow",
		"referer=http://evil.com/exploit",
	}

	// 生成 Benchmark testcase ID 列表 (OWASP Benchmark 1.2: ~2740 个 testcase)
	// 按类别分布: cmdi=251, sqli=504, xss=455, pathtraver=268, etc.
	tcRanges := []struct {
		prefix string
		start  int
		end    int
	}{
		{"cmdi-00/BenchmarkTest", 1, 126},
		{"cmdi-01/BenchmarkTest", 1, 125},
		{"sqli-00/BenchmarkTest", 1, 251},
		{"sqli-01/BenchmarkTest", 1, 253},
		{"xss-00/BenchmarkTest", 1, 228},
		{"xss-01/BenchmarkTest", 1, 227},
		{"pathtraver-00/BenchmarkTest", 1, 134},
		{"pathtraver-01/BenchmarkTest", 1, 134},
		{"crypto-00/BenchmarkTest", 1, 124},
		{"crypto-01/BenchmarkTest", 1, 122},
		{"trustbound-00/BenchmarkTest", 1, 83},
		{"trustbound-01/BenchmarkTest", 1, 43},
		{"weakrand-00/BenchmarkTest", 1, 224},
		{"weakrand-01/BenchmarkTest", 1, 219},
		{"securecookie-00/BenchmarkTest", 1, 36},
		{"securecookie-01/BenchmarkTest", 1, 31},
	}

	// 生成随机 testcase ID
	genTCID := func(rng *rand.Rand) string {
		r := tcRanges[rng.Intn(len(tcRanges))]
		n := rng.Intn(r.end-r.start+1) + r.start
		return fmt.Sprintf("%s%05d", r.prefix, n)
	}

	urls := []string{
		"http://localhost:8080/benchmark/BenchmarkTest",
		"http://localhost:8080/benchmark/BenchmarkTest",
		"http://localhost:8080/benchmark/BenchmarkTest",
		"http://localhost:8080/vuln-lab/endpoint",
		"http://localhost:8080/api/upload",
		"http://localhost:8080/api/search",
	}

	inserted := 0

	// Batch insert helper
	type batch struct {
		vulns []model.Vuln
	}
	var batches []batch
	currentBatch := batch{}

	addVuln := func(vuln model.Vuln) {
		currentBatch.vulns = append(currentBatch.vulns, vuln)
		if len(currentBatch.vulns) >= 200 {
			batches = append(batches, currentBatch)
			currentBatch = batch{}
		}
	}

	// OPEN: 2000 条
	for i := 0; i < 2000; i++ {
		tcID := genTCID(rng)
		vType := vulnTypes[rng.Intn(len(vulnTypes))]
		source := sources[rng.Intn(len(sources))]
		sink := sinks[rng.Intn(len(sinks))]
		path := paths[rng.Intn(len(paths))]
		tainted := taintedData[rng.Intn(len(taintedData))]
		url := fmt.Sprintf("%s/%s", urls[rng.Intn(len(urls))], tcID)

		raw := fmt.Sprintf("open|%s|%s|%d", runID, tcID, i)
		dedup := fmt.Sprintf("%x", md5.Sum([]byte(raw)))

		daysAgo := rng.Intn(7)
		createdAt := now.AddDate(0, 0, -daysAgo).Add(time.Duration(rng.Intn(24)) * time.Hour)

		vuln := model.Vuln{
			ProjectID:       projectID,
			AgentID:         agentID,
			VulnType:        vType,
			Severity:        model.GetSeverity(vType),
			Source:          source,
			PropagationPath: path,
			SinkMethod:      sink,
			TaintedData:     tainted,
			RequestURL:      url,
			RequestMethod:   "POST",
			RunID:           runID,
			TestcaseID:      tcID,
			Status:          "OPEN",
			DedupHash:       dedup,
			FirstSeen:       createdAt,
			LastSeen:        createdAt.Add(1 * time.Hour),
			Count:           rng.Intn(5) + 1,
			CreatedAt:       createdAt,
			UpdatedAt:       createdAt,
		}
		addVuln(vuln)
		inserted++
	}

	// CONFIRMED: 500 条
	for i := 0; i < 500; i++ {
		tcID := genTCID(rng)
		vType := vulnTypes[rng.Intn(len(vulnTypes))]
		source := sources[rng.Intn(len(sources))]
		sink := sinks[rng.Intn(len(sinks))]
		path := paths[rng.Intn(len(paths))]
		tainted := taintedData[rng.Intn(len(taintedData))]
		url := fmt.Sprintf("%s/%s", urls[rng.Intn(len(urls))], tcID)

		raw := fmt.Sprintf("confirmed|%s|%s|%d", runID, tcID, i+10000)
		dedup := fmt.Sprintf("%x", md5.Sum([]byte(raw)))

		daysAgo := rng.Intn(14) + 7
		createdAt := now.AddDate(0, 0, -daysAgo).Add(time.Duration(rng.Intn(24)) * time.Hour)

		vuln := model.Vuln{
			ProjectID:       projectID,
			AgentID:         agentID,
			VulnType:        vType,
			Severity:        model.GetSeverity(vType),
			Source:          source,
			PropagationPath: path,
			SinkMethod:      sink,
			TaintedData:     tainted,
			RequestURL:      url,
			RequestMethod:   "GET",
			RunID:           runID,
			TestcaseID:      tcID,
			Status:          "CONFIRMED",
			DedupHash:       dedup,
			FirstSeen:       createdAt,
			LastSeen:        createdAt.Add(1 * time.Hour),
			Count:           rng.Intn(3) + 1,
			Operator:        "admin",
			CreatedAt:       createdAt,
			UpdatedAt:       createdAt,
		}
		addVuln(vuln)
		inserted++
	}

	// FIXED: 200 条
	for i := 0; i < 200; i++ {
		tcID := genTCID(rng)
		vType := vulnTypes[rng.Intn(len(vulnTypes))]
		source := sources[rng.Intn(len(sources))]
		sink := sinks[rng.Intn(len(sinks))]
		path := paths[rng.Intn(len(paths))]
		tainted := taintedData[rng.Intn(len(taintedData))]
		url := fmt.Sprintf("%s/%s", urls[rng.Intn(len(urls))], tcID)

		raw := fmt.Sprintf("fixed|%s|%s|%d", runID, tcID, i+20000)
		dedup := fmt.Sprintf("%x", md5.Sum([]byte(raw)))

		daysAgo := rng.Intn(30) + 14
		createdAt := now.AddDate(0, 0, -daysAgo).Add(time.Duration(rng.Intn(24)) * time.Hour)

		vuln := model.Vuln{
			ProjectID:       projectID,
			AgentID:         agentID,
			VulnType:        vType,
			Severity:        model.GetSeverity(vType),
			Source:          source,
			PropagationPath: path,
			SinkMethod:      sink,
			TaintedData:     tainted,
			RequestURL:      url,
			RequestMethod:   "GET",
			RunID:           runID,
			TestcaseID:      tcID,
			Status:          "FIXED",
			DedupHash:       dedup,
			FirstSeen:       createdAt,
			LastSeen:        createdAt.Add(1 * time.Hour),
			Count:           1,
			Operator:        "admin",
			CreatedAt:       createdAt,
			UpdatedAt:       createdAt,
		}
		addVuln(vuln)
		inserted++
	}

	// Flush remaining
	if len(currentBatch.vulns) > 0 {
		batches = append(batches, currentBatch)
	}

	// Batch insert
	for _, b := range batches {
		db.Create(&b.vulns)
	}

	log.Printf("Inserted %d vulnerability records", inserted)
}
