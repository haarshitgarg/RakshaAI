package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHealthCheck_GET verifies that GET request to health endpoint returns proper response
// Boundary: Should return 200 status with JSON containing status, timestamp, and service name
func TestHealthCheck_GET(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	HealthCheck(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("Expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
	}

	var response HealthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Errorf("Failed to parse JSON response: %v", err)
	}

	if response.Status != "healthy" {
		t.Errorf("Expected status 'healthy', got '%s'", response.Status)
	}

	if response.Service != "RakshaAI" {
		t.Errorf("Expected service 'RakshaAI', got '%s'", response.Service)
	}

	// Boundary check: Timestamp should be recent (within last 5 seconds)
	timeDiff := time.Since(response.Timestamp)
	if timeDiff > 5*time.Second {
		t.Errorf("Timestamp too old: %v", timeDiff)
	}
}

// TestHealthCheck_POST verifies that non-GET methods are rejected
// Boundary: POST, PUT, DELETE should return 405 Method Not Allowed
func TestHealthCheck_POST(t *testing.T) {
	req := httptest.NewRequest("POST", "/health", nil)
	w := httptest.NewRecorder()

	HealthCheck(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405, got %d", w.Code)
	}

	if w.Body.String() != "Method not allowed\n" {
		t.Errorf("Expected method not allowed message, got: %s", w.Body.String())
	}
}

// TestHealthCheck_PUT verifies that PUT method is rejected
// Boundary: Only GET should be allowed for health check
func TestHealthCheck_PUT(t *testing.T) {
	req := httptest.NewRequest("PUT", "/health", nil)
	w := httptest.NewRecorder()

	HealthCheck(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405, got %d", w.Code)
	}
}

// TestHealthCheck_ResponseFormat verifies the exact JSON structure
// Boundary: Response must have exactly status, timestamp, and service fields
func TestHealthCheck_ResponseFormat(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	HealthCheck(w, req)

	var response map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("Failed to parse JSON: %v", err)
	}

	// Check that exactly 3 fields exist
	if len(response) != 3 {
		t.Errorf("Expected exactly 3 fields, got %d: %v", len(response), response)
	}

	// Check required fields exist
	requiredFields := []string{"status", "timestamp", "service"}
	for _, field := range requiredFields {
		if _, exists := response[field]; !exists {
			t.Errorf("Missing required field: %s", field)
		}
	}
}