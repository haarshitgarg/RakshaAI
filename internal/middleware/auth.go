package middleware

import (
	"context"
	"net/http"
	"strings"
)

type contextKey string

const (
	UserContextKey contextKey = "user"
	APIKeyHeader   string     = "X-API-Key"
)

// User represents a simple user for dummy auth
type User struct {
	ID       string
	Username string
	APIKey   string
}

// Dummy users - in production this would come from database
var dummyUsers = map[string]User{
	"dummy-key-123": {
		ID:       "user-1",
		Username: "demo-user",
		APIKey:   "dummy-key-123",
	},
	"business-key-456": {
		ID:       "user-2", 
		Username: "business-user",
		APIKey:   "business-key-456",
	},
}

// AuthMiddleware validates API keys and adds user to context
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiKey := r.Header.Get(APIKeyHeader)
		if apiKey == "" {
			http.Error(w, `{"error":"Missing API key"}`, http.StatusUnauthorized)
			return
		}

		// Remove "Bearer " prefix if present
		apiKey = strings.TrimPrefix(apiKey, "Bearer ")

		// TODO: Get the Users from DB. Right now its dummy
		user, exists := dummyUsers[apiKey]
		if !exists {
			http.Error(w, `{"error":"Invalid API key"}`, http.StatusUnauthorized)
			return
		}

		// Add user to request context
		ctx := context.WithValue(r.Context(), UserContextKey, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
