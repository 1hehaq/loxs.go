package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/1hehaq/loxs"
)

func main() {
	if len(os.Args) < 2 {
		loxs.PrintMainHelp()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "-h", "-help", "help":
		loxs.PrintMainHelp()
	case "-version", "version":
		loxs.PrintVersion()
	case "sqli":
		runSQLiScanner()
	default:
		if loxs.IsValidScanner(command) {
			fmt.Printf("%sScanner '%s' is not yet implemented%s\n", loxs.Color(loxs.Red, ""), command, loxs.Color(loxs.Reset, ""))
			fmt.Printf("Currently available: sqli\n")
		} else {
			fmt.Printf("%sUnknown command: %s%s\n", loxs.Color(loxs.Red, ""), command, loxs.Color(loxs.Reset, ""))
			loxs.PrintMainHelp()
		}
		os.Exit(1)
	}
}

func runSQLiScanner() {
	fs := flag.NewFlagSet("sqli", flag.ExitOnError)
	
	// Define flags
	url := fs.String("u", "", "Target URL or file containing URLs (required)")
	urlFlag := fs.String("url", "", "Target URL or file containing URLs (required)")
	payloads := fs.String("p", "", "Payload file path (required)")
	payloadsFlag := fs.String("payloads", "", "Payload file path (required)")
	threads := fs.Int("t", 10, "Number of concurrent threads")
	threadsFlag := fs.Int("threads", 10, "Number of concurrent threads")
	timeout := fs.Int("T", 10, "Request timeout in seconds")
	timeoutFlag := fs.Int("timeout", 10, "Request timeout in seconds")
	delay := fs.Int("d", 0, "Delay between requests in milliseconds")
	delayFlag := fs.Int("delay", 0, "Delay between requests in milliseconds")
	cookie := fs.String("c", "", "Cookie header value")
	cookieFlag := fs.String("cookie", "", "Cookie header value")
	userAgent := fs.String("ua", "", "Custom User-Agent header")
	userAgentFlag := fs.String("user-agent", "", "Custom User-Agent header")
	proxy := fs.String("x", "", "Proxy URL (http://host:port)")
	proxyFlag := fs.String("proxy", "", "Proxy URL (http://host:port)")
	output := fs.String("o", "", "Output file for results")
	outputFlag := fs.String("output", "", "Output file for results")
	verbose := fs.Bool("v", false, "Enable verbose output")
	verboseFlag := fs.Bool("verbose", false, "Enable verbose output")
	threshold := fs.Int("th", 10, "Time threshold for time-based detection (seconds)")
	thresholdFlag := fs.Int("threshold", 10, "Time threshold for time-based detection (seconds)")
	help := fs.Bool("h", false, "Show help")
	helpFlag := fs.Bool("help", false, "Show help")

	// Parse flags
	fs.Parse(os.Args[2:])

	// Handle help
	if *help || *helpFlag {
		loxs.PrintScannerHelp("sqli")
		return
	}

	// Resolve flag values (prioritize long form)
	targetURL := *urlFlag
	if targetURL == "" {
		targetURL = *url
	}
	
	payloadFile := *payloadsFlag
	if payloadFile == "" {
		payloadFile = *payloads
	}
	
	numThreads := *threadsFlag
	if fs.Lookup("threads").Value.String() == "10" && fs.Lookup("t").Value.String() != "10" {
		numThreads = *threads
	}
	
	reqTimeout := *timeoutFlag
	if fs.Lookup("timeout").Value.String() == "10" && fs.Lookup("T").Value.String() != "10" {
		reqTimeout = *timeout
	}
	
	_ = *delayFlag // TODO: implement delay functionality
	if fs.Lookup("delay").Value.String() == "0" && fs.Lookup("d").Value.String() != "0" {
		_ = *delay
	}
	
	cookieValue := *cookieFlag
	if cookieValue == "" {
		cookieValue = *cookie
	}
	
	userAgentValue := *userAgentFlag
	if userAgentValue == "" {
		userAgentValue = *userAgent
	}
	
	proxyValue := *proxyFlag
	if proxyValue == "" {
		proxyValue = *proxy
	}
	
	outputFile := *outputFlag
	if outputFile == "" {
		outputFile = *output
	}
	
	isVerbose := *verboseFlag || *verbose
	
	timeThreshold := *thresholdFlag
	if fs.Lookup("threshold").Value.String() == "10" && fs.Lookup("th").Value.String() != "10" {
		timeThreshold = *threshold
	}

	// Validate required flags
	if targetURL == "" {
		fmt.Printf("%sError: URL is required (-u or -url)%s\n", loxs.Color(loxs.Red, ""), loxs.Color(loxs.Reset, ""))
		loxs.PrintScannerHelp("sqli")
		os.Exit(1)
	}

	if payloadFile == "" {
		fmt.Printf("%sError: Payload file is required (-p or -payloads)%s\n", loxs.Color(loxs.Red, ""), loxs.Color(loxs.Reset, ""))
		loxs.PrintScannerHelp("sqli")
		os.Exit(1)
	}

	// Load URLs
	urls, err := loadURLs(targetURL)
	if err != nil {
		fmt.Printf("%sError loading URLs: %v%s\n", loxs.Color(loxs.Red, ""), err, loxs.Color(loxs.Reset, ""))
		os.Exit(1)
	}

	// Load payloads
	payloadList, err := loadPayloads(payloadFile)
	if err != nil {
		fmt.Printf("%sError loading payloads: %v%s\n", loxs.Color(loxs.Red, ""), err, loxs.Color(loxs.Reset, ""))
		os.Exit(1)
	}

	// Print scan info
	fmt.Printf("%s[%s] Starting SQL Injection scan%s\n", loxs.Color(loxs.Cyan, ""), loxs.Arrow, loxs.Color(loxs.Reset, ""))
	fmt.Printf("%s[%s] URLs: %d | Payloads: %d | Threads: %d%s\n", 
		loxs.Color(loxs.Blue, ""), loxs.INFO, len(urls), len(payloadList), numThreads, loxs.Color(loxs.Reset, ""))

	// Create scanner
	scanner := loxs.NewSQLiScanner(numThreads, time.Duration(reqTimeout)*time.Second, 3)
	scanner.SetThreshold(time.Duration(timeThreshold) * time.Second)
	scanner.SetUserAgents([]string{loxs.DefaultUserAgent()})

	// Create feedback handler
	feedback := loxs.NewFeedback(isVerbose, false)
	
	// Setup scan configuration
	config := loxs.ScanConfig{
		URLs:     urls,
		Payloads: payloadList,
		Cookie:   cookieValue,
		Context:  context.Background(),
	}

	var results []loxs.ScanResult
	var vulnerableCount int

	// Progress callback
	progressCallback := func(progress loxs.ScanProgress) {
		feedback.HandleSQLiProgress(progress)
		if isVerbose {
			fmt.Printf("\r%s[%s] Progress: %d/%d scanned, %d vulnerable%s", 
				loxs.Color(loxs.Blue, ""), loxs.INFO, 
				progress.TotalScanned, len(urls)*len(payloadList), 
				progress.TotalFound, loxs.Color(loxs.Reset, ""))
		}
	}

	// Result callback
	resultCallback := func(result loxs.ScanResult) {
		results = append(results, result)
		if result.IsVulnerable {
			vulnerableCount++
		}
		feedback.HandleSQLiResult(result)
	}

	// Start scan
	startTime := time.Now()
	err = scanner.Scan(config, progressCallback, resultCallback)
	if err != nil {
		fmt.Printf("%sError during scan: %v%s\n", loxs.Color(loxs.Red, ""), err, loxs.Color(loxs.Reset, ""))
		os.Exit(1)
	}

	// Wait a moment for final results
	time.Sleep(100 * time.Millisecond)
	
	// Print final results
	elapsed := time.Since(startTime)
	finalProgress := loxs.ScanProgress{
		TotalScanned:   len(results),
		TotalFound:     vulnerableCount,
		VulnerableURLs: getVulnerableURLs(results),
		ElapsedTime:    elapsed,
	}
	
	feedback.HandleScanComplete(finalProgress, "SQLi")

	// Save results if output file specified
	if outputFile != "" {
		err = saveResults(results, outputFile)
		if err != nil {
			fmt.Printf("%sError saving results: %v%s\n", loxs.Color(loxs.Red, ""), err, loxs.Color(loxs.Reset, ""))
		} else {
			fmt.Printf("%s[%s] Results saved to %s%s\n", 
				loxs.Color(loxs.Green, ""), loxs.Check, outputFile, loxs.Color(loxs.Reset, ""))
		}
	}
}

// loadURLs loads URLs from a file or returns single URL
func loadURLs(input string) ([]string, error) {
	// Check if input is a file
	if _, err := os.Stat(input); err == nil {
		file, err := os.Open(input)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		var urls []string
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				urls = append(urls, line)
			}
		}
		return urls, scanner.Err()
	}
	
	// Single URL
	return []string{input}, nil
}

// loadPayloads loads payloads from file
func loadPayloads(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var payloads []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			payloads = append(payloads, line)
		}
	}
	return payloads, scanner.Err()
}

// getVulnerableURLs extracts vulnerable URLs from results
func getVulnerableURLs(results []loxs.ScanResult) []string {
	var vulnerable []string
	for _, result := range results {
		if result.IsVulnerable {
			vulnerable = append(vulnerable, result.URL)
		}
	}
	return vulnerable
}

// saveResults saves scan results to file
func saveResults(results []loxs.ScanResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := bufio.NewWriter(file)
	defer writer.Flush()

	// Write header
	writer.WriteString("# Loxs SQLi Scan Results\n")
	writer.WriteString("# Generated: " + time.Now().Format(time.RFC3339) + "\n\n")

	vulnerableCount := 0
	for _, result := range results {
		if result.IsVulnerable {
			vulnerableCount++
			writer.WriteString(fmt.Sprintf("VULNERABLE: %s\n", result.URL))
			writer.WriteString(fmt.Sprintf("  Payload: %s\n", result.Payload))
			writer.WriteString(fmt.Sprintf("  Response Time: %.2fs\n", result.ResponseTime.Seconds()))
			writer.WriteString(fmt.Sprintf("  Status Code: %d\n", result.StatusCode))
			writer.WriteString(fmt.Sprintf("  Timestamp: %s\n\n", result.Timestamp.Format(time.RFC3339)))
		}
	}

	writer.WriteString(fmt.Sprintf("# Summary: %d vulnerable out of %d total scanned\n", vulnerableCount, len(results)))
	return nil
}
