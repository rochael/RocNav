package repository

import (
	"github.com/rochael/RocNav/internal/models"
	"gorm.io/gorm"
)

type UserRepository struct {
	db *gorm.DB
}

func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{db: db}
}

func (r *UserRepository) Create(user *models.User) error {
	return r.db.Create(user).Error
}

func (r *UserRepository) FindByEmail(email string) (*models.User, error) {
	var user models.User
	err := r.db.Where("email = ?", email).First(&user).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) FindByID(id uint) (*models.User, error) {
	var user models.User
	err := r.db.First(&user, id).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) Update(user *models.User) error {
	// Profile edits must never overwrite a concurrent login or credential change.
	return r.db.Model(user).Select("Email", "Nickname", "IsAdmin", "Enabled").Updates(user).Error
}

func (r *UserRepository) activeUser(user *models.User) *gorm.DB {
	return r.db.Model(&models.User{}).
		Where("id = ? AND enabled = ? AND auth_version = ?", user.ID, true, user.AuthVersion)
}

func (r *UserRepository) ConsumeTOTP(user *models.User, step int64) (bool, error) {
	result := r.activeUser(user).Where("last_totp_step < ?", step).UpdateColumn("last_totp_step", step)
	return result.RowsAffected == 1, result.Error
}

func (r *UserRepository) ReplaceTOTP(user *models.User, secret string, step int64) (bool, error) {
	result := r.activeUser(user).Updates(map[string]any{
		"totp_secret": secret, "last_totp_step": step, "auth_version": user.AuthVersion + 1,
	})
	return result.RowsAffected == 1, result.Error
}

func (r *UserRepository) ReplacePassword(user *models.User, hash string) (bool, error) {
	result := r.activeUser(user).Updates(map[string]any{
		"password_hash": hash, "auth_version": user.AuthVersion + 1,
	})
	return result.RowsAffected == 1, result.Error
}

func (r *UserRepository) List(q string, enabled *bool) ([]models.User, error) {
	var users []models.User
	dbq := r.db.Order("created_at desc")
	if q != "" {
		like := "%" + q + "%"
		dbq = dbq.Where("email LIKE ? OR nickname LIKE ?", like, like)
	}
	if enabled != nil {
		dbq = dbq.Where("enabled = ?", *enabled)
	}
	err := dbq.Find(&users).Error
	return users, err
}
