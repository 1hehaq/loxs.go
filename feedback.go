package loxs

import (
	"fmt"
	"strings"
	"time"

)

type EventType int


func ScannerTypes() []string {
	return []string{
		"SQL Injection",
		"Cross Site Scripting",
		"Open Redirect",
		"Local File Inclusion",
		"CRLF Injection",
	}
}

var FeedbackStatus = func(level string, message string) {
	switch level {
	case "vulnerable":
		fmt.Printf("%s %sVULN: %s\n", Check, GreenBg, message)
	case "not vulnerable":
		fmt.Printf("%s %sNOT VULN: %s\n", Cross, RedBg, message)
	case "scanning":
		fmt.Printf("%s SCANNING: %s\n", Arrow, message)
	case "error":
		fmt.Printf("%s ERROR: %s\n", ERRO, message)
	default:
		fmt.Printf("%s %s: %s\n", INFO, level, message)
	}
}

const (
	EventScanStart EventType = iota
	EventScanComplete
	EventURLStart
	EventURLComplete
	EventVulnerabilityFound
	EventPayloadTest
	EventError
	EventProgress
	EventNotVulnerable
)

type ScanEvent struct {
	Type      EventType
	Scanner   string
	Message   string
	URL       string
	Payload   string
	Timestamp time.Time
	Data      interface{}
}

type Feedback struct {
	verbose bool
	quiet   bool
}

func NewFeedback(verbose, quiet bool) *Feedback {
	return &Feedback{
		verbose: verbose,
		quiet:   quiet,
	}
}

func (f *Feedback) HandleEvent(event ScanEvent) {
	if f.quiet {
		return
	}

	switch event.Type {
	case EventScanStart:
		f.printScanStart(event)
	case EventScanComplete:
		f.printScanComplete(event)
	case EventURLStart:
		f.printURLStart(event)
	case EventURLComplete:
		f.printURLComplete(event)
	case EventVulnerabilityFound:
		f.printVulnerabilityFound(event)
	case EventNotVulnerable:
		f.printNotVulnerable(event)
	case EventPayloadTest:
		f.printPayloadTest(event)
	case EventError:
		f.printError(event)
	case EventProgress:
		f.printProgress(event)
	}
}

func (f *Feedback) printScanStart(event ScanEvent) {
	for _, scanner := range ScannerTypes() {
		Status(INFO, fmt.Sprintf("starting %s scan...", scanner))
	}
}

func (f *Feedback) printScanComplete(event ScanEvent) {
	if progress, ok := event.Data.(ScanProgress); ok {
		f.printScanSummary(progress)
	} else if progress, ok := event.Data.(*ScanProgress); ok {
		f.printScanSummary(*progress)
	}
}

func (f *Feedback) printURLStart(event ScanEvent) {
	Status(INFO, fmt.Sprintf("scanning %s", event.URL))
}

func (f *Feedback) printURLComplete(event ScanEvent) {
	if f.verbose && event.Message == "" {
		Status(INFO, fmt.Sprintf("completed scanning of %s", event.URL))
	} else {
		Status(ERRO, fmt.Sprintf("error scanning %s: %s", event.URL, event.Message))
	}
}

func (f *Feedback) printVulnerabilityFound(event ScanEvent) {
	if result, ok := event.Data.(ScanResult); ok {
		if f.verbose {
			Status(INFO, fmt.Sprintf("scanning with payload: %s", result.Payload))
		}
		Status(Check, fmt.Sprintf("vulnerable: %s - response time: %.2f seconds", result.URL, result.ResponseTime.Seconds()))
	}
}

func (f *Feedback) printNotVulnerable(event ScanEvent) {
	if result, ok := event.Data.(ScanResult); ok {
		if f.verbose {
			fmt.Printf("%s Scanning with payload: %s\n", Arrow, result.Payload)
		}
		fmt.Printf("%s Not Vulnerable: %s - response time: %.2fs\n", Arrow, result.URL, result.ResponseTime.Seconds())
	}
}

func (f *Feedback) printPayloadTest(event ScanEvent) {
	if f.verbose {
		fmt.Printf("%s[→] Scanning with payload: %s\n", Color(Yellow, ""), event.Payload)
	}
}

func (f *Feedback) printError(event ScanEvent) {
	fmt.Printf("%s[!] Error: %s\n", Color(Red, ""), event.Message)
	if f.verbose && event.URL != "" {
		fmt.Printf("%s    URL: %s\n", Color(Red, ""), event.URL)
	}
}

func (f *Feedback) printProgress(event ScanEvent) {
	if f.verbose {
		if progress, ok := event.Data.(ScanProgress); ok {
			fmt.Printf("%s[i] Progress: %d scanned, %d found\n",
				Color(Blue, ""), progress.TotalScanned, progress.TotalFound)
		}
	}
}

func (f *Feedback) printScanSummary(progress ScanProgress) {
	summary := []string{
		"→ Scanning finished.",
		fmt.Sprintf("• Total found: %s%d%s", Color(Green, ""), progress.TotalFound, Color(Yellow, "")),
		fmt.Sprintf("• Total scanned: %d", progress.TotalScanned),
		fmt.Sprintf("• Time taken: %d seconds", int(progress.ElapsedTime.Seconds())),
	}

	maxLength := 0
	for _, line := range summary {
		cleanLine := f.stripColorCodes(line)
		if len(cleanLine) > maxLength {
			maxLength = len(cleanLine)
		}
	}

	border := "┌" + strings.Repeat("─", maxLength+2) + "┐"
	bottomBorder := "└" + strings.Repeat("─", maxLength+2) + "┘"

	fmt.Printf("%s\n%s\n", Color(Yellow, ""), border)
	for _, line := range summary {
		cleanLine := f.stripColorCodes(line)
		padding := maxLength - len(cleanLine)
		fmt.Printf("%s│ %s%s │%s\n", Color(Yellow, ""), line, strings.Repeat(" ", padding), Color(Yellow, ""))
	}
	fmt.Printf("%s%s\n", Color(Yellow, ""), bottomBorder)
}

func (f *Feedback) centerString(s string, width int) string {
	if len(s) >= width {
		return s
	}
	padding := width - len(s)
	leftPad := padding / 2
	rightPad := padding - leftPad
	return strings.Repeat(" ", leftPad) + s + strings.Repeat(" ", rightPad)
}

func (f *Feedback) stripColorCodes(s string) string {
	result := s
	result = strings.ReplaceAll(result, Color(Green, ""), "")
	result = strings.ReplaceAll(result, Color(Yellow, ""), "")
	result = strings.ReplaceAll(result, Color(Red, ""), "")
	result = strings.ReplaceAll(result, Color(Blue, ""), "")
	result = strings.ReplaceAll(result, Color(Cyan, ""), "")
	result = strings.ReplaceAll(result, Color(Purple, ""), "")
	return result
}

func (f *Feedback) HandleSQLiResult(result ScanResult) {
	event := ScanEvent{
		Type:      EventVulnerabilityFound,
		Scanner:   "SQLi",
		URL:       result.URL,
		Payload:   result.Payload,
		Timestamp: result.Timestamp,
		Data:      result,
	}

	if result.IsVulnerable {
		event.Type = EventVulnerabilityFound
	} else {
		event.Type = EventNotVulnerable
	}

	if result.Error != nil {
		event.Type = EventError
		event.Message = result.Error.Error()
	}

	f.HandleEvent(event)
}

func (f *Feedback) HandleSQLiProgress(progress ScanProgress) {
	event := ScanEvent{
		Type:      EventProgress,
		Scanner:   "SQLi",
		Timestamp: time.Now(),
		Data:      progress,
	}
	f.HandleEvent(event)
}

func (f *Feedback) HandleScanStart(scannerName string) {
	event := ScanEvent{
		Type:      EventScanStart,
		Scanner:   scannerName,
		Timestamp: time.Now(),
	}
	f.HandleEvent(event)
}

func (f *Feedback) HandleURLStart(url string, scannerName string) {
	event := ScanEvent{
		Type:      EventURLStart,
		Scanner:   scannerName,
		URL:       url,
		Timestamp: time.Now(),
	}
	f.HandleEvent(event)
}

func (f *Feedback) HandleScanComplete(progress ScanProgress, scannerName string) {
	event := ScanEvent{
		Type:      EventScanComplete,
		Scanner:   scannerName,
		Timestamp: time.Now(),
		Data:      progress,
	}
	f.HandleEvent(event)
}
