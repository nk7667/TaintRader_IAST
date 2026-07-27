package handler

import (
	"net/http"
	"time"

	"iast-server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type AgentHandler struct {
	DB *gorm.DB
}

type RegisterRequest struct {
	ProjectID uint   `json:"project_id" binding:"required"`
	AppName   string `json:"app_name" binding:"required"`
	Hostname  string `json:"hostname"`
	Pid       int    `json:"pid"`
}

type HeartbeatRequest struct {
	AgentID    uint `json:"agent_id" binding:"required"`
	ActiveReqs int  `json:"active_requests"`
}

func (h *AgentHandler) Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	agent := model.Agent{
		ProjectID:     req.ProjectID,
		AppName:       req.AppName,
		Hostname:      req.Hostname,
		Pid:           req.Pid,
		Status:        "online",
		LastHeartbeat: time.Now(),
	}

	if err := h.DB.Create(&agent).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"agent_id": agent.ID, "status": "registered"})
}

func (h *AgentHandler) Heartbeat(c *gin.Context) {
	var req HeartbeatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	result := h.DB.Model(&model.Agent{}).Where("id = ?", req.AgentID).
		Updates(map[string]interface{}{
			"last_heartbeat": time.Now(),
			"status":         "online",
		})

	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (h *AgentHandler) List(c *gin.Context) {
	var agents []model.Agent
	h.DB.Order("created_at DESC").Find(&agents)

	now := time.Now()
	for i := range agents {
		if now.Sub(agents[i].LastHeartbeat) > 90*time.Second {
			agents[i].Status = "offline"
		}
	}

	c.JSON(http.StatusOK, agents)
}
