package control

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"TOTAL/db"
	"TOTAL/models"
)

func GenerateAES256Key() ([]byte, error) {
	key := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, key)
	return key, err
}

func EncryptAESGCM(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func DecryptAESGCM(key []byte, ciphertextBase64 string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertextBase64)
	if err != nil {
		return "", errors.New("密文 Base64 格式錯誤")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("密文長度不合法")
	}
	nonce, cipherData := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, cipherData, nil)
	if err != nil {
		return "", errors.New("解密失敗：密文遭竄改或金鑰不符")
	}
	return string(plaintext), nil
}

func CreateAESKeyHandler(c *gin.Context) {
	var dto models.CreateKeyDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	rawKey, _ := GenerateAES256Key()
	keyRecord := models.AESKey{
		Name:     dto.Name,
		KeyValue: base64.StdEncoding.EncodeToString(rawKey),
	}
	db.DB.Create(&keyRecord)
	c.JSON(http.StatusCreated, gin.H{"message": "AES 金鑰建立成功", "data": keyRecord})
}

func GetAESKeysHandler(c *gin.Context) {
	var keys []models.AESKey
	db.DB.Order("id asc").Find(&keys)
	c.JSON(http.StatusOK, keys)
}

func DeleteAESKeyHandler(c *gin.Context) {
	idStr := c.Param("id")
	id, _ := strconv.ParseUint(idStr, 10, 64)
	result := db.DB.Delete(&models.AESKey{}, id)
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "找不到金鑰或已被刪除"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("AES 金鑰 ID %d 軟刪除成功", id)})
}

func EncryptAESHandler(c *gin.Context) {
	var dto models.EncryptDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.AESKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AES 金鑰不存在或已被刪除"})
		return
	}
	rawKey, _ := base64.StdEncoding.DecodeString(key.KeyValue)
	ciphertext, err := EncryptAESGCM(rawKey, dto.Plaintext)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key_id": key.ID, "ciphertext": ciphertext})
}

func DecryptAESHandler(c *gin.Context) {
	var dto models.DecryptDTO
	if err := c.ShouldBindJSON(&dto); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "請求格式錯誤: " + err.Error()})
		return
	}
	var key models.AESKey
	if err := db.DB.First(&key, dto.KeyID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AES 金鑰不存在或已被刪除"})
		return
	}
	rawKey, _ := base64.StdEncoding.DecodeString(key.KeyValue)
	plaintext, err := DecryptAESGCM(rawKey, dto.Ciphertext)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key_id": key.ID, "plaintext": plaintext})
}
