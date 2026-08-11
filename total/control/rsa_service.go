package control

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"TOTAL/db"
	"TOTAL/models"
)

func GenerateRSAKeyPair() (pubPEM string, privPEM string, err error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	privBytes := x509.MarshalPKCS1PrivateKey(privKey)
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes}))

	pubBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return "", "", err
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))

	return pubPEM, privPEM, nil
}

func ParsePubKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("解析公鑰失敗")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return pub.(*rsa.PublicKey), nil
}

func ParsePrivKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("解析私鑰失敗")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func CreateRSAKeyHandler(c *gin.Context) {
	var dto models.CreateKeyDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	pubPEM, privPEM, _ := GenerateRSAKeyPair()
	keyRecord := models.RSAKey{Name: dto.Name, PublicKey: pubPEM, PrivateKey: privPEM}
	db.DB.Create(&keyRecord)
	c.JSON(http.StatusCreated, gin.H{"message": "RSA 金鑰對建立成功", "data": keyRecord})
}

func GetRSAKeysHandler(c *gin.Context) {
	var keys []models.RSAKey
	db.DB.Order("id asc").Find(&keys)
	c.JSON(http.StatusOK, keys)
}

func DeleteRSAKeyHandler(c *gin.Context) {
	idStr := c.Param("id")
	id, _ := strconv.ParseUint(idStr, 10, 64)
	result := db.DB.Delete(&models.RSAKey{}, id)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "找不到金鑰或已被刪除"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("RSA 金鑰 ID %d 軟刪除成功", id)})
}

func EncryptRSAHandler(c *gin.Context) {
	var dto models.EncryptDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.RSAKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "RSA 金鑰不存在或已被刪除"})
		return
	}
	pubKey, err := ParsePubKey(key.PublicKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "公鑰解析失敗"})
		return
	}
	cipherBytes, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, []byte(dto.Plaintext))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密失敗"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key_id": key.ID, "ciphertext": base64.StdEncoding.EncodeToString(cipherBytes)})
}

func DecryptRSAHandler(c *gin.Context) {
	var dto models.DecryptDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.RSAKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "RSA 金鑰不存在或已被刪除"})
		return
	}
	cipherBytes, err := base64.StdEncoding.DecodeString(dto.Ciphertext)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "密文 Base64 格式錯誤"})
		return
	}
	privKey, err := ParsePrivKey(key.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "私鑰解析失敗"})
		return
	}
	plainBytes, err := rsa.DecryptPKCS1v15(rand.Reader, privKey, cipherBytes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "解密失敗"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key_id": key.ID, "plaintext": string(plainBytes)})
}

func SignHandler(c *gin.Context) {
	var dto models.SignDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.RSAKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "RSA 金鑰不存在或已被刪除"})
		return
	}
	privKey, err := ParsePrivKey(key.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "私鑰解析失敗"})
		return
	}
	hashed := sha256.Sum256([]byte(dto.Message))
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed[:])
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "簽章失敗"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"key_id":    key.ID,
		"message":   dto.Message,
		"signature": base64.StdEncoding.EncodeToString(sigBytes),
	})
}

func VerifyHandler(c *gin.Context) {
	var dto models.VerifyDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.RSAKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "RSA 金鑰不存在或已被刪除"})
		return
	}
	pubKey, err := ParsePubKey(key.PublicKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "公鑰解析失敗"})
		return
	}
	sigBytes, err := base64.StdEncoding.DecodeString(dto.Signature)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "簽章 Base64 解碼失敗"})
		return
	}
	hashed := sha256.Sum256([]byte(dto.Message))
	err = rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hashed[:], sigBytes)
	c.JSON(http.StatusOK, gin.H{"key_id": key.ID, "valid": (err == nil)})
}
