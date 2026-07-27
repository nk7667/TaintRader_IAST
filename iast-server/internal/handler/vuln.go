package handler

import (
	"fmt"
	"net/http"
	"time"

	"iast-server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type VulnHandler struct {
	DB *gorm.DB
}

type VulnReportRequest struct {
	ProjectID       uint   `json:"project_id" binding:"required"`
	AgentID         uint   `json:"agent_id"`
	VulnType        string `json:"vuln_type" binding:"required"`
	Source          string `json:"source"`
	PropagationPath string `json:"propagation_path"`
	SinkMethod      string `json:"sink_method"`
	TaintedData     string `json:"tainted_data"`
	RequestURL      string `json:"request_url"`
	RequestMethod   string `json:"request_method"`
	RunID           string `json:"run_id"`
	TestcaseID      string `json:"testcase_id"`
}

type StatusUpdateRequest struct {
	Status   string `json:"status" binding:"required"`
	Operator string `json:"operator"`
}

type BatchStatusUpdateRequest struct {
	IDs      []uint `json:"ids" binding:"required"`
	Status   string `json:"status" binding:"required"`
	Operator string `json:"operator"`
}

func (h *VulnHandler) Report(c *gin.Context) {
	var req VulnReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	dedupHash := model.CalcDedupHash(req.ProjectID, req.RunID, req.TestcaseID, req.VulnType, req.Source, req.SinkMethod, req.RequestURL)
	severity := model.GetSeverity(req.VulnType)
	now := time.Now()

	// 去重: 相同 dedup_hash 只更新 last_seen + count
	var existing model.Vuln
	result := h.DB.Where("dedup_hash = ?", dedupHash).First(&existing)

	if result.RowsAffected > 0 {
		// 更新已有记录
		h.DB.Model(&existing).Updates(map[string]interface{}{
			"last_seen": now,
			"count":     existing.Count + 1,
		})
		c.JSON(http.StatusOK, gin.H{"status": "dedup_updated", "id": existing.ID})
		return
	}

	// 新增
	vuln := model.Vuln{
		ProjectID:       req.ProjectID,
		AgentID:         req.AgentID,
		VulnType:        req.VulnType,
		Severity:        severity,
		Source:          req.Source,
		PropagationPath: req.PropagationPath,
		SinkMethod:      req.SinkMethod,
		TaintedData:     req.TaintedData,
		RequestURL:      req.RequestURL,
		RequestMethod:   req.RequestMethod,
		RunID:           req.RunID,
		TestcaseID:      req.TestcaseID,
		Status:          model.StatusOpen,
		DedupHash:       dedupHash,
		FirstSeen:       now,
		LastSeen:        now,
		Count:           1,
	}

	if err := h.DB.Create(&vuln).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"status": "created", "id": vuln.ID})
}

func (h *VulnHandler) List(c *gin.Context) {
	page := 1
	pageSize := 20
	if p, ok := c.GetQuery("page"); ok {
		fmt.Sscanf(p, "%d", &page)
	}
	if ps, ok := c.GetQuery("page_size"); ok {
		fmt.Sscanf(ps, "%d", &pageSize)
	}

	query := h.DB.Model(&model.Vuln{})

	// 筛选
	if projectID := c.Query("project_id"); projectID != "" {
		query = query.Where("project_id = ?", projectID)
	}
	if vulnType := c.Query("vuln_type"); vulnType != "" {
		query = query.Where("vuln_type = ?", vulnType)
	}
	if severity := c.Query("severity"); severity != "" {
		query = query.Where("severity = ?", severity)
	}
	if status := c.Query("status"); status != "" {
		query = query.Where("status = ?", status)
	}
	if runID := c.Query("run_id"); runID != "" {
		query = query.Where("run_id = ?", runID)
	}
	if testcaseID := c.Query("testcase_id"); testcaseID != "" {
		query = query.Where("testcase_id = ?", testcaseID)
	}

	var total int64
	query.Count(&total)

	var vulns []model.Vuln
	query.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&vulns)

	c.JSON(http.StatusOK, gin.H{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     vulns,
	})
}

func (h *VulnHandler) GetByID(c *gin.Context) {
	id := c.Param("id")
	var vuln model.Vuln
	if err := h.DB.First(&vuln, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "vuln not found"})
		return
	}
	c.JSON(http.StatusOK, vuln)
}

func (h *VulnHandler) UpdateStatus(c *gin.Context) {
	id := c.Param("id")
	var req StatusUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 验证状态值
	validStatuses := map[string]bool{
		model.StatusOpen: true, model.StatusConfirmed: true,
		model.StatusFixed: true, model.StatusIgnored: true,
	}
	if !validStatuses[req.Status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid status"})
		return
	}

	now := time.Now()
	result := h.DB.Model(&model.Vuln{}).Where("id = ?", id).
		Updates(map[string]interface{}{
			"status":      req.Status,
			"operator":    req.Operator,
			"operated_at": &now,
		})

	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "vuln not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

func (h *VulnHandler) BatchUpdateStatus(c *gin.Context) {
	var req BatchStatusUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 验证状态值
	validStatuses := map[string]bool{
		model.StatusOpen: true, model.StatusConfirmed: true,
		model.StatusFixed: true, model.StatusIgnored: true,
	}
	if !validStatuses[req.Status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid status"})
		return
	}

	now := time.Now()
	result := h.DB.Model(&model.Vuln{}).Where("id IN ?", req.IDs).
		Updates(map[string]interface{}{
			"status":      req.Status,
			"operator":    req.Operator,
			"operated_at": &now,
		})

	c.JSON(http.StatusOK, gin.H{"updated": result.RowsAffected})
}
