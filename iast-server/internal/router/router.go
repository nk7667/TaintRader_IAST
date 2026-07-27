package router

import (
	"iast-server/internal/handler"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func Setup(r *gin.Engine, db *gorm.DB) {
	agentH := &handler.AgentHandler{DB: db}
	vulnH := &handler.VulnHandler{DB: db}
	projectH := &handler.ProjectHandler{DB: db}
	statsH := &handler.StatsHandler{DB: db}

	api := r.Group("/api")
	{
		// Agent
		api.POST("/agent/register", agentH.Register)
		api.POST("/agent/heartbeat", agentH.Heartbeat)
		api.GET("/agent/list", agentH.List)

		// Vuln
		api.POST("/vuln/report", vulnH.Report)
		api.GET("/vuln/list", vulnH.List)
		api.GET("/vuln/:id", vulnH.GetByID)
		api.PUT("/vuln/:id/status", vulnH.UpdateStatus)
		api.PUT("/vuln/batch-status", vulnH.BatchUpdateStatus)

		// Project
		api.POST("/project", projectH.Create)
		api.GET("/project/list", projectH.List)
		api.GET("/project/:id", projectH.GetByID)

		// Stats
		api.GET("/stats/overview", statsH.Overview)
		api.GET("/stats/trend", statsH.Trend)
	}
}
