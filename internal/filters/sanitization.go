package filters

import (
	"regexp"
	"strings"

	"github.com/haarshitgarg/RakshaAI.git/pkg/models"
)

// Patterns for potentially dangerous content
var dangerousPatterns = []*regexp.Regexp{
	// URLs that might be suspicious
	regexp.MustCompile(`https?://[^\s]+`),
	// Email addresses
	regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`),
	// Phone numbers (basic pattern)
	regexp.MustCompile(`\b\d{3}-\d{3}-\d{4}\b`),
	// Credit card patterns (basic)
	regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`),
	// Social security numbers
	regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
}

// Basic profanity filter (minimal set for demo)
var profanityWords = []string{
	"damn", "hell", "crap", // Add more as needed
}

// ApplyContentSanitization removes or flags dangerous content
func ApplyContentSanitization(result models.FilterResponse) models.FilterResponse {
	originalText := result.FilteredText
	sanitizedText := originalText
	riskIncrease := 0.0

	// Check for URLs
	urlPattern := regexp.MustCompile(`https?://[^\s]+`)
	if urlPattern.MatchString(originalText) {
		result.Flags = append(result.Flags, string(models.FlagSuspiciousURL))
		// Remove URLs for safety
		sanitizedText = urlPattern.ReplaceAllString(sanitizedText, "[URL_REMOVED]")
		riskIncrease += 0.1
	}

	// Check for email addresses
	emailPattern := regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
	if emailPattern.MatchString(originalText) {
		result.Flags = append(result.Flags, string(models.FlagSensitiveData))
		// Mask email addresses
		sanitizedText = emailPattern.ReplaceAllString(sanitizedText, "[EMAIL_MASKED]")
		riskIncrease += 0.05
	}

	// Check for phone numbers
	phonePattern := regexp.MustCompile(`\b\d{3}-\d{3}-\d{4}\b`)
	if phonePattern.MatchString(originalText) {
		result.Flags = append(result.Flags, string(models.FlagSensitiveData))
		sanitizedText = phonePattern.ReplaceAllString(sanitizedText, "[PHONE_MASKED]")
		riskIncrease += 0.05
	}

	// Check for credit card patterns
	ccPattern := regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`)
	if ccPattern.MatchString(originalText) {
		result.Flags = append(result.Flags, string(models.FlagSensitiveData))
		sanitizedText = ccPattern.ReplaceAllString(sanitizedText, "[CREDIT_CARD_MASKED]")
		riskIncrease += 0.3 // High risk for financial data
	}

	// Basic profanity check
	lowerText := strings.ToLower(sanitizedText)
	for _, word := range profanityWords {
		if strings.Contains(lowerText, word) {
			result.Flags = append(result.Flags, string(models.FlagProfanity))
			// Replace profanity with asterisks
			sanitizedText = strings.ReplaceAll(sanitizedText, word, strings.Repeat("*", len(word)))
			riskIncrease += 0.02
			break // Only flag once
		}
	}

	// Update the filtered text and risk score
	result.FilteredText = sanitizedText
	result.RiskScore = min(result.RiskScore + riskIncrease, 1.0)

	return result
}