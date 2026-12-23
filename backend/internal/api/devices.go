package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/middleware"
	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/models"
)

type DeviceHandler struct {
	DB *pgxpool.Pool
}

type registerDeviceRequest struct {
	AccountID   string `json:"account_id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type registerDeviceResponse struct {
	Device       models.Device `json:"device"`
	SymmetricKey string        `json:"symmetric_key"`
}

func (h *DeviceHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerDeviceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.AccountID == "" || req.Name == "" || req.Fingerprint == "" {
		http.Error(w, `{"error":"account_id, name, and fingerprint required"}`, http.StatusBadRequest)
		return
	}

	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		slog.Error("failed to generate symmetric key", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	symmetricKey := hex.EncodeToString(keyBytes)

	var device models.Device
	err := h.DB.QueryRow(r.Context(),
		`INSERT INTO devices (account_id, name, fingerprint, symmetric_key)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id, account_id, name, fingerprint, settings, last_seen, created_at`,
		req.AccountID, req.Name, req.Fingerprint, symmetricKey,
	).Scan(&device.ID, &device.AccountID, &device.Name, &device.Fingerprint,
		&device.Settings, &device.LastSeen, &device.CreatedAt)
	if err != nil {
		slog.Error("failed to register device", "error", err)
		http.Error(w, `{"error":"device registration failed, fingerprint may already exist"}`, http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(registerDeviceResponse{
		Device:       device,
		SymmetricKey: symmetricKey,
	})
}

func (h *DeviceHandler) Validate(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var device models.Device
	err := h.DB.QueryRow(r.Context(),
		`SELECT id, account_id, name, fingerprint, settings, last_seen, created_at
		 FROM devices WHERE id = $1`, deviceID,
	).Scan(&device.ID, &device.AccountID, &device.Name, &device.Fingerprint,
		&device.Settings, &device.LastSeen, &device.CreatedAt)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"valid": true, "device": device})
}

func (h *DeviceHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var settings json.RawMessage
	err := h.DB.QueryRow(r.Context(),
		"SELECT settings FROM devices WHERE id = $1", deviceID,
	).Scan(&settings)
	if err != nil {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(settings)
}

func (h *DeviceHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var settings json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}

	accountID := r.Context().Value(middleware.AccountIDKey).(string)

	tag, err := h.DB.Exec(r.Context(),
		`UPDATE devices SET settings = $1 WHERE id = $2
		 AND account_id = (SELECT id FROM accounts WHERE id = $3)`,
		settings, deviceID, accountID,
	)
	if err != nil {
		slog.Error("failed to update settings", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"device not found or not owned by account"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
}

func (h *DeviceHandler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	tag, err := h.DB.Exec(r.Context(),
		"UPDATE devices SET last_seen = $1 WHERE id = $2",
		time.Now(), deviceID,
	)
	if err != nil {
		slog.Error("heartbeat failed", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"device not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (h *DeviceHandler) UploadLogs(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")

	var logs []struct {
		LogType string          `json:"log_type"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&logs); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	tx, err := h.DB.Begin(r.Context())
	if err != nil {
		slog.Error("failed to begin transaction", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	for _, entry := range logs {
		_, err := tx.Exec(r.Context(),
			`INSERT INTO device_logs (device_id, log_type, data) VALUES ($1, $2, $3)`,
			deviceID, entry.LogType, entry.Data,
		)
		if err != nil {
			slog.Error("failed to insert log", "error", err)
			http.Error(w, `{"error":"failed to store logs"}`, http.StatusInternalServerError)
			return
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		slog.Error("failed to commit logs", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"accepted": len(logs)})
}

func (h *DeviceHandler) ListByAccount(w http.ResponseWriter, r *http.Request) {
	accountID := chi.URLParam(r, "accountId")

	rows, err := h.DB.Query(r.Context(),
		`SELECT id, account_id, name, fingerprint, settings, last_seen, created_at
		 FROM devices WHERE account_id = $1 ORDER BY created_at DESC`, accountID,
	)
	if err != nil {
		slog.Error("failed to list devices", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var devices []models.Device
	for rows.Next() {
		var d models.Device
		if err := rows.Scan(&d.ID, &d.AccountID, &d.Name, &d.Fingerprint,
			&d.Settings, &d.LastSeen, &d.CreatedAt); err != nil {
			slog.Error("failed to scan device", "error", err)
			continue
		}
		devices = append(devices, d)
	}

	if devices == nil {
		devices = []models.Device{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(devices)
}
