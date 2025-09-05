package models

import "time"

// FilterRequest represents the incoming request to filter content
type FilterRequest struct {
	Text string `json:"text" validate:"required,max=10000"`
}

// FilterResponse represents the response from the filter endpoint
type FilterResponse struct {
	FilteredText string    `json:"filtered_text"`
	RiskScore    float64   `json:"risk_score"`    // 0.0 to 1.0
	Flags        []string  `json:"flags"`         // Security flags detected
	Safe         bool      `json:"safe"`          // Overall safety assessment
	ProcessedAt  time.Time `json:"processed_at"`
}

// SecurityFlag represents different types of security issues
type SecurityFlag string

const (
	FlagPromptInjection SecurityFlag = "potential_injection"
	FlagSuspiciousURL   SecurityFlag = "suspicious_url"
	FlagExcessiveLength SecurityFlag = "excessive_length"
	FlagProfanity       SecurityFlag = "profanity"
	FlagSensitiveData   SecurityFlag = "sensitive_data"
)