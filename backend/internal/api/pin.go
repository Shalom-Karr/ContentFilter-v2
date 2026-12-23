package api

import (
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/middleware"
	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/models"
)

type PinHandler struct {
	DB *pgxpool.Pool
}

// --- Request/Response types ---

type setPinRequest struct {
	Pin             string   `json:"pin"`
	MaxPauseMinutes int      `json:"max_pause_minutes"`
	Permissions     []string `json:"permissions"`
}

type verifyPinRequest struct {
	Pin string `json:"pin"`
}

type verifyPinResponse struct {
	Valid           bool     `json:"valid"`
	Permissions     []string `json:"permissions"`
	MaxPauseMinutes int      `json:"max_pause_minutes"`
}

type pauseRequest struct {
	Pin             string `json:"pin"`
	DurationMinutes int    `json:"duration_minutes"`
}

type pauseResponse struct {
	Paused           bool      `json:"paused"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

type requestUnblockRequest struct {
	Pin    string `json:"pin"`
	Domain string `json:"domain"`
	Reason string `json:"reason"`
}

type reviewUnblockRequest struct {
	Status string `json:"status"` // "approved" or "denied"
}

// --- Admin endpoints ---

// SetPin sets or updates the PIN for a device (admin only).
// PUT /api/devices/{id}/pin
func (h *PinHandler) SetPin(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	accountID := r.Context().Value(middleware.AccountIDKey).(string)

	var req setPinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Pin == "" {
		http.Error(w, `{"error":"pin required"}`, http.StatusBadRequest)
		return
	}
	if len(req.Pin) < 4 || len(req.Pin) > 8 {
		http.Error(w, `{"error":"pin must be 4-8 characters"}`, http.StatusBadRequest)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Pin), bcrypt.DefaultCost)
	if err != nil {
		slog.Error("failed to hash pin", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	// Validate permissions
	validPerms := map[string]bool{"pause": true, "request_unblock": true, "view_status": true}
	for _, p := range req.Permissions {
		if !validPerms[p] {
			http.Error(w, `{"error":"invalid permission: `+p+`"}`, http.StatusBadRequest)
			return
		}
	}

	tag, err := h.DB.Exec(r.Context(),
		`UPDATE devices SET pin_hash = $1, max_pause_minutes = $2, pin_permissions = $3
		 WHERE id = $4 AND account_id = $5`,
		string(hash), req.MaxPauseMinutes, req.Permissions, deviceID, accountID,
	)
	if err != nil {
		slog.Error("failed to set pin", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"device not found or not owned by account"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "pin_set"})
}

// CancelPause cancels an active pause (admin only).
// DELETE /api/devices/{id}/pause
func (h *PinHandler) CancelPause(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	accountID := r.Context().Value(middleware.AccountIDKey).(string)

	// Verify device belongs to account
	var exists bool
	err := h.DB.QueryRow(r.Context(),
		"SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1 AND account_id = $2)",
		deviceID, accountID,
	).Scan(&exists)
	if err != nil || !exists {
		http.Error(w, `{"error":"device not found or not owned by account"}`, http.StatusNotFound)
		return
	}

	tag, err := h.DB.Exec(r.Context(),
		`UPDATE device_pauses SET cancelled = true
		 WHERE device_id = $1 AND cancelled = false AND expires_at > NOW()`,
		deviceID,
	)
	if err != nil {
		slog.Error("failed to cancel pause", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"no active pause to cancel"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "pause_cancelled"})
}

// ListUnblockRequests returns pending unblock requests for an account (admin only).
// GET /api/accounts/{accountId}/unblock-requests
func (h *PinHandler) ListUnblockRequests(w http.ResponseWriter, r *http.Request) {
	accountID := chi.URLParam(r, "accountId")

	rows, err := h.DB.Query(r.Context(),
		`SELECT ur.id, ur.device_id, ur.domain, ur.reason, ur.status,
		        ur.reviewed_by, ur.created_at, ur.reviewed_at
		 FROM unblock_requests ur
		 JOIN devices d ON d.id = ur.device_id
		 WHERE d.account_id = $1
		 ORDER BY ur.created_at DESC`, accountID,
	)
	if err != nil {
		slog.Error("failed to list unblock requests", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var requests []models.UnblockRequest
	for rows.Next() {
		var req models.UnblockRequest
		if err := rows.Scan(&req.ID, &req.DeviceID, &req.Domain, &req.Reason,
			&req.Status, &req.ReviewedBy, &req.CreatedAt, &req.ReviewedAt); err != nil {
			slog.Error("failed to scan unblock request", "error", err)
			continue
		}
		requests = append(requests, req)
	}

	if requests == nil {
		requests = []models.UnblockRequest{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(requests)
}

// ReviewUnblockRequest approves or denies an unblock request (admin only).
// PUT /api/unblock-requests/{id}
func (h *PinHandler) ReviewUnblockRequest(w http.ResponseWriter, r *http.Request) {
	requestID := chi.URLParam(r, "id")
	accountID := r.Context().Value(middleware.AccountIDKey).(string)

	var req reviewUnblockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Status != "approved" && req.Status != "denied" {
		http.Error(w, `{"error":"status must be 'approved' or 'denied'"}`, http.StatusBadRequest)
		return
	}

	// Verify the request belongs to this account's devices and is still pending
	var domain string
	var deviceAccountID string
	err := h.DB.QueryRow(r.Context(),
		`SELECT ur.domain, d.account_id FROM unblock_requests ur
		 JOIN devices d ON d.id = ur.device_id
		 WHERE ur.id = $1 AND ur.status = 'pending'`,
		requestID,
	).Scan(&domain, &deviceAccountID)
	if err != nil {
		http.Error(w, `{"error":"unblock request not found or already reviewed"}`, http.StatusNotFound)
		return
	}
	if deviceAccountID != accountID {
		http.Error(w, `{"error":"not authorized to review this request"}`, http.StatusForbidden)
		return
	}

	now := time.Now()
	tag, err := h.DB.Exec(r.Context(),
		`UPDATE unblock_requests SET status = $1, reviewed_by = $2, reviewed_at = $3
		 WHERE id = $4 AND status = 'pending'`,
		req.Status, accountID, now, requestID,
	)
	if err != nil {
		slog.Error("failed to review unblock request", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"request already reviewed"}`, http.StatusConflict)
		return
	}

	// If approved, add domain to a device-specific whitelist in settings
	if req.Status == "approved" {
		_, err = h.DB.Exec(r.Context(),
			`UPDATE devices SET settings = jsonb_set(
				COALESCE(settings, '{}'::jsonb),
				'{whitelisted_domains}',
				COALESCE(settings->'whitelisted_domains', '[]'::jsonb) || to_jsonb($1::text)
			 )
			 FROM unblock_requests ur
			 WHERE devices.id = ur.device_id AND ur.id = $2`,
			domain, requestID,
		)
		if err != nil {
			slog.Error("failed to whitelist domain", "error", err)
			// Don't fail the review, just log
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": req.Status})
}

// --- Device-authenticated endpoints ---

// VerifyPin verifies a PIN against the stored hash.
// POST /api/devices/{id}/verify-pin
func (h *PinHandler) VerifyPin(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var req verifyPinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Pin == "" {
		http.Error(w, `{"error":"pin required"}`, http.StatusBadRequest)
		return
	}

	var pinHash string
	var maxPause int
	var permissions []string
	err := h.DB.QueryRow(r.Context(),
		`SELECT COALESCE(pin_hash, ''), max_pause_minutes, pin_permissions
		 FROM devices WHERE id = $1`,
		deviceID,
	).Scan(&pinHash, &maxPause, &permissions)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	if pinHash == "" {
		http.Error(w, `{"error":"no pin configured for this device"}`, http.StatusBadRequest)
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(pinHash), []byte(req.Pin)); err != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(verifyPinResponse{Valid: false})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(verifyPinResponse{
		Valid:           true,
		Permissions:     permissions,
		MaxPauseMinutes: maxPause,
	})
}

// CreatePause temporarily pauses filtering for a device.
// POST /api/devices/{id}/pause
func (h *PinHandler) CreatePause(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var req pauseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Pin == "" {
		http.Error(w, `{"error":"pin required"}`, http.StatusBadRequest)
		return
	}
	if req.DurationMinutes <= 0 {
		http.Error(w, `{"error":"duration_minutes must be positive"}`, http.StatusBadRequest)
		return
	}

	// Fetch device PIN config
	var pinHash string
	var maxPause int
	var permissions []string
	err := h.DB.QueryRow(r.Context(),
		`SELECT COALESCE(pin_hash, ''), max_pause_minutes, pin_permissions
		 FROM devices WHERE id = $1`,
		deviceID,
	).Scan(&pinHash, &maxPause, &permissions)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	if pinHash == "" {
		http.Error(w, `{"error":"no pin configured for this device"}`, http.StatusBadRequest)
		return
	}

	// Verify PIN
	if err := bcrypt.CompareHashAndPassword([]byte(pinHash), []byte(req.Pin)); err != nil {
		http.Error(w, `{"error":"invalid pin"}`, http.StatusUnauthorized)
		return
	}

	// Check "pause" permission
	hasPause := false
	for _, p := range permissions {
		if p == "pause" {
			hasPause = true
			break
		}
	}
	if !hasPause {
		http.Error(w, `{"error":"pin does not have pause permission"}`, http.StatusForbidden)
		return
	}

	// Check max duration
	if maxPause == 0 {
		http.Error(w, `{"error":"pause is disabled for this device"}`, http.StatusForbidden)
		return
	}
	if req.DurationMinutes > maxPause {
		http.Error(w, `{"error":"duration exceeds maximum allowed pause time"}`, http.StatusBadRequest)
		return
	}

	// Check for existing active pause
	var activePauseExists bool
	err = h.DB.QueryRow(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM device_pauses
		 WHERE device_id = $1 AND cancelled = false AND expires_at > NOW())`,
		deviceID,
	).Scan(&activePauseExists)
	if err != nil {
		slog.Error("failed to check active pause", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if activePauseExists {
		http.Error(w, `{"error":"a pause is already active for this device"}`, http.StatusConflict)
		return
	}

	// Create pause
	expiresAt := time.Now().Add(time.Duration(req.DurationMinutes) * time.Minute)
	_, err = h.DB.Exec(r.Context(),
		`INSERT INTO device_pauses (device_id, expires_at, created_by)
		 VALUES ($1, $2, 'pin')`,
		deviceID, expiresAt,
	)
	if err != nil {
		slog.Error("failed to create pause", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	remaining := int(math.Ceil(time.Until(expiresAt).Seconds()))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(pauseResponse{
		Paused:           true,
		ExpiresAt:        expiresAt,
		RemainingSeconds: remaining,
	})
}

// GetPauseStatus checks the current pause status for a device.
// GET /api/devices/{id}/pause
func (h *PinHandler) GetPauseStatus(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var expiresAt time.Time
	err := h.DB.QueryRow(r.Context(),
		`SELECT expires_at FROM device_pauses
		 WHERE device_id = $1 AND cancelled = false AND expires_at > NOW()
		 ORDER BY expires_at DESC LIMIT 1`,
		deviceID,
	).Scan(&expiresAt)
	if err != nil {
		// No active pause
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.PauseStatus{Active: false})
		return
	}

	remaining := int(math.Ceil(time.Until(expiresAt).Seconds()))
	if remaining < 0 {
		remaining = 0
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(models.PauseStatus{
		Active:           true,
		ExpiresAt:        expiresAt,
		RemainingSeconds: remaining,
	})
}

// RequestUnblock submits a domain unblock request.
// POST /api/devices/{id}/request-unblock
func (h *PinHandler) RequestUnblock(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var req requestUnblockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Pin == "" || req.Domain == "" {
		http.Error(w, `{"error":"pin and domain required"}`, http.StatusBadRequest)
		return
	}

	// Verify PIN
	var pinHash string
	var permissions []string
	err := h.DB.QueryRow(r.Context(),
		`SELECT COALESCE(pin_hash, ''), pin_permissions FROM devices WHERE id = $1`,
		deviceID,
	).Scan(&pinHash, &permissions)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	if pinHash == "" {
		http.Error(w, `{"error":"no pin configured for this device"}`, http.StatusBadRequest)
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(pinHash), []byte(req.Pin)); err != nil {
		http.Error(w, `{"error":"invalid pin"}`, http.StatusUnauthorized)
		return
	}

	// Check "request_unblock" permission
	hasUnblock := false
	for _, p := range permissions {
		if p == "request_unblock" {
			hasUnblock = true
			break
		}
	}
	if !hasUnblock {
		http.Error(w, `{"error":"pin does not have request_unblock permission"}`, http.StatusForbidden)
		return
	}

	var unblockReq models.UnblockRequest
	err = h.DB.QueryRow(r.Context(),
		`INSERT INTO unblock_requests (device_id, domain, reason)
		 VALUES ($1, $2, $3)
		 RETURNING id, device_id, domain, reason, status, created_at`,
		deviceID, req.Domain, req.Reason,
	).Scan(&unblockReq.ID, &unblockReq.DeviceID, &unblockReq.Domain,
		&unblockReq.Reason, &unblockReq.Status, &unblockReq.CreatedAt)
	if err != nil {
		slog.Error("failed to create unblock request", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(unblockReq)
}
