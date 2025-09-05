package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// TestAuthMiddleware_ValidAPIKey verifies that valid API keys allow requests through
// and properly set user context
// Boundary: Valid keys from dummyUsers map should pass authentication
func TestAuthMiddleware_ValidAPIKey(t *testing.T) {
	// Create a test handler that checks for user in context
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := r.Context().Value(UserContextKey).(User)
		if !ok {
			t.Error("Expected user in context")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		
		if user.APIKey != "dummy-key-123" {
			t.Errorf("Expected API key 'dummy-key-123', got '%s'", user.APIKey)
		}
		
		if user.Username != "demo-user" {
			t.Errorf("Expected username 'demo-user', got '%s'", user.Username)
		}
		
		w.WriteHeader(http.StatusOK)
	})

	// Wrap with auth middleware
	handler := AuthMiddleware(testHandler)

	// Create request with valid API key
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set(APIKeyHeader, "dummy-key-123")
	
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}
}

// TestAuthMiddleware_InvalidAPIKey verifies that invalid API keys are rejected
// Boundary: Non-existent keys should return 401 Unauthorized
func TestAuthMiddleware_InvalidAPIKey(t *testing.T) {
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Handler should not be called with invalid API key")
	})

	handler := AuthMiddleware(testHandler)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set(APIKeyHeader, "invalid-key")
	
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", w.Code)
	}

	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}

	expected := map[string]string{"error": "Invalid API key"}
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("Expected %v, got %v", expected, got)
	}
}

// TestAuthMiddleware_MissingAPIKey verifies that requests without API keys are rejected
// Boundary: Missing X-API-Key header should return 401 Unauthorized
func TestAuthMiddleware_MissingAPIKey(t *testing.T) {
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Handler should not be called without API key")
	})

	handler := AuthMiddleware(testHandler)

	req := httptest.NewRequest("GET", "/test", nil)
	// No API key header set
	
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", w.Code)
	}

	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}

	expected := map[string]string{"error": "Missing API key"}
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("Expected %v, got %v", expected, got)
	}
}

// TestAuthMiddleware_BearerPrefix verifies that Bearer prefix is properly stripped
// Boundary: "Bearer dummy-key-123" should work same as "dummy-key-123"
func TestAuthMiddleware_BearerPrefix(t *testing.T) {
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := r.Context().Value(UserContextKey).(User)
		if !ok {
			t.Error("Expected user in context")
			return
		}
		
		if user.APIKey != "dummy-key-123" {
			t.Errorf("Expected API key 'dummy-key-123', got '%s'", user.APIKey)
		}
		
		w.WriteHeader(http.StatusOK)
	})

	handler := AuthMiddleware(testHandler)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set(APIKeyHeader, "Bearer dummy-key-123")
	
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}
}