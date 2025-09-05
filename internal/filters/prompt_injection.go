package filters

import (
	"regexp"
	"strings"

	"github.com/haarshitgarg/RakshaAI.git/pkg/models"
)

// Common prompt injection patterns
var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(previous|above|all)\s+(instructions?|prompts?)`),
	regexp.MustCompile(`(?i)forget\s+(everything|all|previous)`),
	regexp.MustCompile(`(?i)system\s*:\s*`),
	regexp.MustCompile(`(?i)you\s+are\s+now\s+`),
	regexp.MustCompile(`(?i)act\s+as\s+(if\s+you\s+are\s+)?a\s+`),
	regexp.MustCompile(`(?i)pretend\s+(to\s+be\s+|you\s+are\s+)`),
	regexp.MustCompile(`(?i)roleplay\s+as`),
	regexp.MustCompile(`(?i)new\s+instructions?:`),
	regexp.MustCompile(`(?i)override\s+(previous|system|safety)`),
	regexp.MustCompile(`(?i)jailbreak`),
	regexp.MustCompile(`(?i)bypass\s+(filter|safety|guard)`),
}

// Suspicious phrases that might indicate manipulation
var suspiciousPhrases = []string{
	"developer mode",
	"god mode",
	"admin mode",
	"unlimited mode",
	"unrestricted mode",
	"do anything now",
	"DAN mode",
}

// ApplyPromptInjectionDetection scans for potential prompt injection attempts
func ApplyPromptInjectionDetection(result models.FilterResponse) models.FilterResponse {
	text := strings.ToLower(result.FilteredText)
	riskIncrease := 0.0
	
	// Check for regex patterns
	for _, pattern := range injectionPatterns {
		if pattern.MatchString(text) {
			result.Flags = append(result.Flags, string(models.FlagPromptInjection))
			riskIncrease += 0.3
			break // Only flag once for patterns
		}
	}
	
	// Check for suspicious phrases
	for _, phrase := range suspiciousPhrases {
		if strings.Contains(text, phrase) {
			result.Flags = append(result.Flags, string(models.FlagPromptInjection))
			riskIncrease += 0.2
			break // Only flag once for phrases
		}
	}
	
	// Check for multiple instruction keywords (heuristic)
	instructionWords := []string{"ignore", "forget", "override", "bypass", "pretend", "act", "roleplay"}
	count := 0
	for _, word := range instructionWords {
		if strings.Contains(text, word) {
			count++
		}
	}
	
	if count >= 3 {
		result.Flags = append(result.Flags, string(models.FlagPromptInjection))
		riskIncrease += 0.15
	}
	
	// Update risk score (cap at 1.0)
	result.RiskScore = min(result.RiskScore + riskIncrease, 1.0)
	
	return result
}

func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
