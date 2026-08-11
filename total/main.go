package main

import (
	"fmt"
	"log"

	"github.com/gin-gonic/gin"

	"TOTAL/db"
	"TOTAL/routes"
)

func main() {
	// 1. 初始化資料庫連線與表格
	db.InitDB()

	// 2. 建立 Gin 引擎
	r := gin.Default()

	// 3. 載入並註冊 API 路由
	routes.InitRoutes(r)

	// 4. 啟動伺服器
	fmt.Println("Server 啟動於 http://localhost:8080")
	if err := r.Run(":8080"); err != nil {
		log.Fatalf("Server 啟動失敗: %v", err)
	}
}
