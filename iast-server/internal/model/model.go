package model

import (
	"crypto/md5"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// 严重度常量
const (
	SeverityCritical = "Critical"
	SeverityHigh     = "High"
	SeverityMedium   = "Medium"
	SeverityLow      = "Low"
)

// 漏洞状态常量
const (
	StatusOpen      = "OPEN"
	StatusConfirmed = "CONFIRMED"
	StatusFixed     = "FIXED"
	StatusIgnored   = "IGNORED"
)

// 按漏洞类型自动分配严重度
var VulnSeverityMap = map[string]string{
	"CommandInjection": SeverityCritical,
	"Deserialization":  SeverityCritical,
	"SqlInjection":     SeverityHigh,
	"SSRF":             SeverityHigh,
	"PathTraversal":    SeverityMedium,
}

type Project struct {
	ID          uint           `gorm:"primaryKey" json:"id"`
	Name        string         `gorm:"size:100;not null;uniqueIndex" json:"name"`
	Description string         `gorm:"size:500" json:"description"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"-"`
}

type Agent struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	ProjectID     uint      `gorm:"index;not null" json:"project_id"`
	AppName       string    `gorm:"size:100;not null" json:"app_name"`
	Hostname      string    `gorm:"size:100" json:"hostname"`
	Pid           int       `json:"pid"`
	Status        string    `gorm:"size:20;default:online" json:"status"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	CreatedAt     time.Time `json:"created_at"`
}

type Vuln struct {
	ID              uint           `gorm:"primaryKey" json:"id"`
	ProjectID       uint           `gorm:"index;not null" json:"project_id"`
	AgentID         uint           `gorm:"index" json:"agent_id"`
	VulnType        string         `gorm:"size:50;not null;index" json:"vuln_type"`
	Severity        string         `gorm:"size:20;not null;index" json:"severity"`
	Source          string         `gorm:"size:200" json:"source"`
	PropagationPath string         `gorm:"size:500" json:"propagation_path"`
	SinkMethod      string         `gorm:"size:200" json:"sink_method"`
	TaintedData     string         `gorm:"size:2000" json:"tainted_data"`
	RequestURL      string         `gorm:"size:500" json:"request_url"`
	RequestMethod   string         `gorm:"size:10" json:"request_method"`
	RunID           string         `gorm:"size:100;index" json:"run_id"`
	TestcaseID      string         `gorm:"size:50;index" json:"testcase_id"`
	Status          string         `gorm:"size:20;not null;default:OPEN;index" json:"status"`
	DedupHash       string         `gorm:"size:32;uniqueIndex" json:"dedup_hash"`
	FirstSeen       time.Time      `json:"first_seen"`
	LastSeen        time.Time      `json:"last_seen"`
	Count           int            `gorm:"default:1" json:"count"`
	Operator        string         `gorm:"size:50" json:"operator"`
	OperatedAt      *time.Time     `json:"operated_at"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	DeletedAt       gorm.DeletedAt `gorm:"index" json:"-"`
}

// CalcDedupHash 计算去重哈希；Benchmark 报告按运行批次和 testcase 隔离。
func CalcDedupHash(projectID uint, runID, testcaseID, vulnType, source, sinkMethod, requestURL string) string {
	raw := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s", projectID, runID, testcaseID, vulnType, source, sinkMethod, requestURL)
	return fmt.Sprintf("%x", md5.Sum([]byte(raw)))
}

// GetSeverity 根据漏洞类型获取严重度
func GetSeverity(vulnType string) string {
	if s, ok := VulnSeverityMap[vulnType]; ok {
		return s
	}
	return SeverityMedium
}
