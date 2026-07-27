package handler

import (
	"fmt"
	"net/http"
	"time"

	"iast-server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type StatsHandler struct {
	DB *gorm.DB
}

func (h *StatsHandler) Overview(c *gin.Context) {
	var total int64
	h.DB.Model(&model.Vuln{}).Count(&total)

	// 按类型分布
	type TypeCount struct {
		VulnType string `json:"vuln_type"`
		Count    int64  `json:"count"`
	}
	var typeCounts []TypeCount
	h.DB.Model(&model.Vuln{}).Select("vuln_type, count(*) as count").
		Group("vuln_type").Scan(&typeCounts)

	// 按状态分布
	type StatusCount struct {
		Status string `json:"status"`
		Count  int64  `json:"count"`
	}
	var statusCounts []StatusCount
	h.DB.Model(&model.Vuln{}).Select("status, count(*) as count").
		Group("status").Scan(&statusCounts)

	// 按严重度分布
	type SeverityCount struct {
		Severity string `json:"severity"`
		Count    int64  `json:"count"`
	}
	var severityCounts []SeverityCount
	h.DB.Model(&model.Vuln{}).Select("severity, count(*) as count").
		Group("severity").Scan(&severityCounts)

	c.JSON(http.StatusOK, gin.H{
		"total":       total,
		"by_type":     typeCounts,
		"by_status":   statusCounts,
		"by_severity": severityCounts,
	})
}

func (h *StatsHandler) Trend(c *gin.Context) {
	days := 7
	if d, ok := c.GetQuery("days"); ok {
		fmt.Sscanf(d, "%d", &days)
	}

	type DayCount struct {
		Date  string `json:"date"`
		Count int64  `json:"count"`
	}
	var trends []DayCount

	for i := days - 1; i >= 0; i-- {
		date := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
		var count int64
		h.DB.Model(&model.Vuln{}).
			Where("date(created_at) = ?", date).
			Count(&count)
		trends = append(trends, DayCount{Date: date, Count: count})
	}

	c.JSON(http.StatusOK, trends)
}
