package handler

import (
	"net/http"

	"iast-server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type ProjectHandler struct {
	DB *gorm.DB
}

type CreateProjectRequest struct {
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
}

func (h *ProjectHandler) Create(c *gin.Context) {
	var req CreateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	project := model.Project{
		Name:        req.Name,
		Description: req.Description,
	}

	if err := h.DB.Create(&project).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"id": project.ID, "name": project.Name})
}

func (h *ProjectHandler) List(c *gin.Context) {
	var projects []model.Project
	h.DB.Order("created_at DESC").Find(&projects)

	// 附加统计
	type ProjectStats struct {
		model.Project
		AgentCount int64 `json:"agent_count"`
		VulnCount  int64 `json:"vuln_count"`
	}

	var result []ProjectStats
	for _, p := range projects {
		var agentCount, vulnCount int64
		h.DB.Model(&model.Agent{}).Where("project_id = ?", p.ID).Count(&agentCount)
		h.DB.Model(&model.Vuln{}).Where("project_id = ?", p.ID).Count(&vulnCount)
		result = append(result, ProjectStats{
			Project:    p,
			AgentCount: agentCount,
			VulnCount:  vulnCount,
		})
	}

	c.JSON(http.StatusOK, result)
}

func (h *ProjectHandler) GetByID(c *gin.Context) {
	id := c.Param("id")
	var project model.Project
	if err := h.DB.First(&project, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "project not found"})
		return
	}

	var agents []model.Agent
	h.DB.Where("project_id = ?", project.ID).Find(&agents)

	var vulnCount int64
	h.DB.Model(&model.Vuln{}).Where("project_id = ?", project.ID).Count(&vulnCount)

	c.JSON(http.StatusOK, gin.H{
		"project":    project,
		"agents":     agents,
		"vuln_count": vulnCount,
	})
}
