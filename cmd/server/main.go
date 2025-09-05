package main

import (
	"log"
	"net/http"

	"github.com/haarshitgarg/RakshaAI.git/internal/handlers"
	"github.com/haarshitgarg/RakshaAI.git/internal/middleware"
)

func main() {
	mux := http.NewServeMux()

	// Health check endpoint
	mux.HandleFunc("/health", handlers.HealthCheck)

	// API routes with authentication middleware
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/api/v1/filter", handlers.FilterHandler)
	
	// Wrap API routes with auth middleware
	mux.Handle("/api/", middleware.AuthMiddleware(apiMux))

	log.Println("Starting RakshaAI server on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}