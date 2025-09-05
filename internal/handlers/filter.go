package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/haarshitgarg/RakshaAI.git/internal/filters"
	"github.com/haarshitgarg/RakshaAI.git/internal/middleware"
	"github.com/haarshitgarg/RakshaAI.git/pkg/models"
)

// FilterHandler processes text through security filters
func FilterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	// Get user from context (added by auth middleware)
	user, ok := r.Context().Value(middleware.UserContextKey).(middleware.User)
	if !ok {
		http.Error(w, `{"error":"User not found in context"}`, http.StatusInternalServerError)
		return
	}

	// Parse request body
	var req models.FilterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
		return
	}

	// Validate request
	if req.Text == "" {
		http.Error(w, `{"error":"Text field is required"}`, http.StatusBadRequest)
		return
	}

	log.Printf("Processing filter request for user: %s", user.Username)

	// Initialize filter result
	result := models.FilterResponse{
		FilteredText: req.Text,
		Flags:        []string{},
		ProcessedAt:  time.Now(),
	}

	// Apply filters
	result = filters.ApplyLengthValidation(result)
	result = filters.ApplyPromptInjectionDetection(result)
	result = filters.ApplyContentSanitization(result)

	// Calculate overall safety
	result.Safe = result.RiskScore < 0.5

	// Return response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(result)
}
