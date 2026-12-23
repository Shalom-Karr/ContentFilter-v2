package models

import (
	"encoding/json"
	"time"
)

type Account struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	TOTPSecret   string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

type Device struct {
	ID               string          `json:"id"`
	AccountID        string          `json:"account_id"`
	Name             string          `json:"name"`
	Fingerprint      string          `json:"fingerprint"`
	SymmetricKey     string          `json:"-"`
	Settings         json.RawMessage `json:"settings"`
	PinHash          string          `json:"-"`
	MaxPauseDuration int             `json:"max_pause_minutes"`
	PinPermissions   []string        `json:"pin_permissions"`
	LastSeen         time.Time       `json:"last_seen"`
	CreatedAt        time.Time       `json:"created_at"`
}

type DeviceLog struct {
	ID        string          `json:"id"`
	DeviceID  string          `json:"device_id"`
	LogType   string          `json:"log_type"`
	Data      json.RawMessage `json:"data"`
	Timestamp time.Time       `json:"timestamp"`
}

type BlocklistEntry struct {
	ID        string    `json:"id"`
	Category  string    `json:"category"`
	Domain    string    `json:"domain"`
	CreatedAt time.Time `json:"created_at"`
}

type UninstallChallenge struct {
	ID            string    `json:"id"`
	DeviceID      string    `json:"device_id"`
	ChallengeCode string    `json:"challenge_code"`
	ResponseCode  string    `json:"response_code"`
	ExpiresAt     time.Time `json:"expires_at"`
	Used          bool      `json:"used"`
}

type PauseRequest struct {
	DeviceID string `json:"device_id"`
	Duration int    `json:"duration_minutes"`
	PinCode  string `json:"pin"`
}

type PauseStatus struct {
	Active           bool      `json:"active"`
	ExpiresAt        time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

type UnblockRequest struct {
	ID         string    `json:"id"`
	DeviceID   string    `json:"device_id"`
	Domain     string    `json:"domain"`
	Reason     string    `json:"reason"`
	Status     string    `json:"status"`
	ReviewedBy *string   `json:"reviewed_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ReviewedAt *time.Time `json:"reviewed_at,omitempty"`
}
