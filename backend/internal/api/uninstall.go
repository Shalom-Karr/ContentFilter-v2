package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/middleware"
)

type UninstallHandler struct {
	DB           *pgxpool.Pool
	ServerSecret string
}

type challengeRequest struct {
	DeviceID string `json:"device_id"`
}

type challengeResponse struct {
	ChallengeCode string    `json:"challenge_code"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type verifyRequest struct {
	DeviceID      string `json:"device_id"`
	ChallengeCode string `json:"challenge_code"`
}

type verifyResponse struct {
	ResponseCode string `json:"response_code"`
}

func (h *UninstallHandler) CreateChallenge(w http.ResponseWriter, r *http.Request) {
	var req challengeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.DeviceID == "" {
		http.Error(w, `{"error":"device_id required"}`, http.StatusBadRequest)
		return
	}

	// Verify device exists
	var symmetricKey string
	err := h.DB.QueryRow(r.Context(),
		"SELECT symmetric_key FROM devices WHERE id = $1", req.DeviceID,
	).Scan(&symmetricKey)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	hourTimestamp := time.Now().Truncate(time.Hour).Unix()
	challengeCode := generateCode(req.DeviceID+fmt.Sprintf("%d", hourTimestamp), h.ServerSecret)

	// Response = HMAC-SHA256(challengeCode + "uninstall", deviceSecret)
	responseCode := generateCode(challengeCode+"uninstall", symmetricKey)

	expiresAt := time.Now().Add(time.Hour)

	_, err = h.DB.Exec(r.Context(),
		`INSERT INTO uninstall_challenges (device_id, challenge_code, response_code, expires_at)
		 VALUES ($1, $2, $3, $4)`,
		req.DeviceID, challengeCode, responseCode, expiresAt,
	)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(challengeResponse{
		ChallengeCode: challengeCode,
		ExpiresAt:     expiresAt,
	})
}

func (h *UninstallHandler) Verify(w http.ResponseWriter, r *http.Request) {
	// Admin-only: requires JWT auth (enforced by router)
	_ = r.Context().Value(middleware.AccountIDKey)

	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.DeviceID == "" || req.ChallengeCode == "" {
		http.Error(w, `{"error":"device_id and challenge_code required"}`, http.StatusBadRequest)
		return
	}

	var responseCode string
	err := h.DB.QueryRow(r.Context(),
		`SELECT response_code FROM uninstall_challenges
		 WHERE device_id = $1 AND challenge_code = $2 AND used = false AND expires_at > now()`,
		req.DeviceID, req.ChallengeCode,
	).Scan(&responseCode)
	if err != nil {
		http.Error(w, `{"error":"invalid or expired challenge"}`, http.StatusBadRequest)
		return
	}

	_, err = h.DB.Exec(r.Context(),
		`UPDATE uninstall_challenges SET used = true
		 WHERE device_id = $1 AND challenge_code = $2`,
		req.DeviceID, req.ChallengeCode,
	)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(verifyResponse{ResponseCode: responseCode})
}

func generateCode(message, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(message))
	hash := mac.Sum(nil)

	num := new(big.Int).SetBytes(hash)
	mod := new(big.Int).SetInt64(100_000_000)
	code := new(big.Int).Mod(num, mod)

	return fmt.Sprintf("%08d", code.Int64())
}
