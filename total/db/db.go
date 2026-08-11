package db

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"TOTAL/models"
)

var DB *gorm.DB

func LoadConfig(filename string) (models.Config, error) {
	var config models.Config
	file, err := os.Open(filename)
	if err != nil {
		return config, err
	}
	defer file.Close()

	err = json.NewDecoder(file).Decode(&config)
	return config, err
}

func InitDB() {
	cfg, err := LoadConfig("config.json")
	if err != nil {
		log.Fatalf("讀取設定檔 config.json 失敗: %v", err)
	}

	dsn := fmt.Sprintf(
		"host=%s user=%s password=%s dbname=%s port=%d sslmode=%s TimeZone=%s",
		cfg.Host, cfg.User, cfg.Password, cfg.DBName, cfg.Port, cfg.SSLMode, cfg.TimeZone,
	)

	DB, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatalf("資料庫連線失敗: %v", err)
	}

	fmt.Println("資料庫連線成功！")

	if err := DB.AutoMigrate(&models.AESKey{}, &models.RSAKey{}); err != nil {
		log.Fatalf("AutoMigrate 失敗: %v", err)
	}
}
