package routes

import (
	"github.com/gin-gonic/gin"

	"TOTAL/control"
)

// InitRoutes 初始化與註冊所有 API 路由
func InitRoutes(r *gin.Engine) {
	v1 := r.Group("/api")
	{
		// --- AES 路由 ---
		v1.POST("/aes/keys", control.CreateAESKeyHandler)
		v1.GET("/aes/keys", control.GetAESKeysHandler)
		v1.DELETE("/aes/keys/:id", control.DeleteAESKeyHandler)
		v1.POST("/aes/encrypt", control.EncryptAESHandler)
		v1.POST("/aes/decrypt", control.DecryptAESHandler)

		// --- RSA 路由 ---
		v1.POST("/rsa/keys", control.CreateRSAKeyHandler)
		v1.GET("/rsa/keys", control.GetRSAKeysHandler)
		v1.DELETE("/rsa/keys/:id", control.DeleteRSAKeyHandler)
		v1.POST("/rsa/encrypt", control.EncryptRSAHandler)
		v1.POST("/rsa/decrypt", control.DecryptRSAHandler)
		v1.POST("/rsa/sign", control.SignHandler)
		v1.POST("/rsa/verify", control.VerifyHandler)
	}
}
