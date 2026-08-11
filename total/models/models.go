package models

import (
	"gorm.io/gorm"
)

type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
	TimeZone string `json:"timezone"`
}

type AESKey struct {
	ID        uint           `gorm:"primaryKey;autoIncrement" json:"id"`
	Name      string         `gorm:"type:varchar(255);not null" json:"name"`
	KeyValue  string         `gorm:"type:text;not null" json:"key_value"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`
}

type RSAKey struct {
	ID         uint           `gorm:"primaryKey;autoIncrement" json:"id"`
	Name       string         `gorm:"type:varchar(255);not null" json:"name"`
	PublicKey  string         `gorm:"type:text;not null" json:"public_key"`
	PrivateKey string         `gorm:"type:text;not null" json:"private_key"`
	DeletedAt  gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`
}

type CreateKeyDTO struct {
	Name string `json:"name" binding:"required"`
}

type EncryptDTO struct {
	KeyID     uint   `json:"key_id" binding:"required"`
	Plaintext string `json:"plaintext" binding:"required"`
}

type DecryptDTO struct {
	KeyID      uint   `json:"key_id" binding:"required"`
	Ciphertext string `json:"ciphertext" binding:"required"`
}

type SignDTO struct {
	KeyID   uint   `json:"key_id" binding:"required"`
	Message string `json:"message" binding:"required"`
}

type VerifyDTO struct {
	KeyID     uint   `json:"key_id" binding:"required"`
	Message   string `json:"message" binding:"required"`
	Signature string `json:"signature" binding:"required"`
}
