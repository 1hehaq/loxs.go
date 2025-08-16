package loxs

import (
	"testing"
)

func TestFeedback(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.HandleEvent(ScanEvent{
		Type: EventVulnerabilityFound,
		Scanner: "SQL Injection",
		URL: "https://example.com",
		Payload: "1' OR '1'='1'",
		Message: "Vulnerable",
		Data: ScanResult{
			URL: "https://example.com",
			Payload: "1' OR '1'='1'",
			ResponseTime: 1.0,
		},
	})
}

func TestFeedback_printNotVulnerable(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.printNotVulnerable(ScanEvent{
		Type: EventNotVulnerable,
		Scanner: "SQL Injection",
		URL: "https://example.com",
		Payload: "1' OR '1'='1'",
		Message: "Not Vulnerable",
	})
}

func TestFeedback_printPayloadTest(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.printPayloadTest(ScanEvent{
		Type: EventPayloadTest,
		Scanner: "SQL Injection",
		URL: "https://example.com",
		Payload: "1' OR '1'='1'",
	})
}

func TestFeedback_printError(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.printError(ScanEvent{
		Type: EventError,
		Scanner: "SQL Injection",
		URL: "https://example.com",
		Payload: "1' OR '1'='1'",
		Message: "Error",
	})
}

func TestFeedback_printProgress(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.printProgress(ScanEvent{
		Type: EventProgress,
		Scanner: "SQL Injection",
		Data: ScanProgress{
			TotalScanned: 10,
			TotalFound: 5,
		},
	})
}

func TestFeedback_printScanComplete(t *testing.T) {
	feedback := NewFeedback(true, false)
	feedback.printScanComplete(ScanEvent{
		Type: EventScanComplete,
		Scanner: "SQL Injection",
		Data: ScanProgress{
			TotalScanned: 10,
			TotalFound: 5,
		},
	})	
}