package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type BlocklistHandler struct {
	DB *pgxpool.Pool
}

type addDomainsRequest struct {
	Domains []string `json:"domains"`
}

func (h *BlocklistHandler) GetCategory(w http.ResponseWriter, r *http.Request) {
	category := chi.URLParam(r, "category")

	rows, err := h.DB.Query(r.Context(),
		"SELECT domain FROM blocklists WHERE category = $1 ORDER BY domain", category,
	)
	if err != nil {
		slog.Error("failed to query blocklist", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/plain")
	var count int
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			continue
		}
		if count > 0 {
			fmt.Fprint(w, "\n")
		}
		fmt.Fprint(w, domain)
		count++
	}
}

func (h *BlocklistHandler) AddDomains(w http.ResponseWriter, r *http.Request) {
	category := chi.URLParam(r, "category")

	var req addDomainsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if len(req.Domains) == 0 {
		http.Error(w, `{"error":"domains required"}`, http.StatusBadRequest)
		return
	}

	tx, err := h.DB.Begin(r.Context())
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	var added int
	for _, domain := range req.Domains {
		domain = strings.TrimSpace(strings.ToLower(domain))
		if domain == "" {
			continue
		}
		tag, err := tx.Exec(r.Context(),
			`INSERT INTO blocklists (category, domain) VALUES ($1, $2)
			 ON CONFLICT (category, domain) DO NOTHING`,
			category, domain,
		)
		if err != nil {
			slog.Error("failed to insert domain", "error", err, "domain", domain)
			continue
		}
		added += int(tag.RowsAffected())
	}

	if err := tx.Commit(r.Context()); err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"added": added})
}

func (h *BlocklistHandler) RemoveDomain(w http.ResponseWriter, r *http.Request) {
	category := chi.URLParam(r, "category")
	domain := chi.URLParam(r, "domain")

	tag, err := h.DB.Exec(r.Context(),
		"DELETE FROM blocklists WHERE category = $1 AND domain = $2",
		category, domain,
	)
	if err != nil {
		slog.Error("failed to delete domain", "error", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, `{"error":"domain not found in category"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
}
