package filters

import (
	"unicode/utf8"

	"github.com/haarshitgarg/RakshaAI.git/pkg/models"
)

const (
	// Length limits for different risk levels
	MaxSafeLength    = 1000  // Characters
	MaxWarningLength = 5000  // Characters  
	MaxDangerLength  = 10000 // Absolute maximum
)

// ApplyLengthValidation checks text length and applies appropriate risk scoring
func ApplyLengthValidation(result models.FilterResponse) models.FilterResponse {
	textLength := utf8.RuneCountInString(result.FilteredText)
	
	switch {
	case textLength > MaxDangerLength:
		// Truncate extremely long text
		runes := []rune(result.FilteredText)
		result.FilteredText = string(runes[:MaxDangerLength]) + "...[TRUNCATED]"
		result.Flags = append(result.Flags, string(models.FlagExcessiveLength))
		result.RiskScore += 0.4
		
	case textLength > MaxWarningLength:
		// High risk but don't truncate
		result.Flags = append(result.Flags, string(models.FlagExcessiveLength))
		result.RiskScore += 0.2
		
	case textLength > MaxSafeLength:
		// Medium risk, just flag
		result.RiskScore += 0.1
	}
	
	// Ensure risk score doesn't exceed 1.0
	if result.RiskScore > 1.0 {
		result.RiskScore = 1.0
	}
	
	return result
}