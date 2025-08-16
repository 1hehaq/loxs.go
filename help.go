package loxs

import (
	"fmt"
	"strings"
)

// Scanner represents available scanner types
type Scanner struct {
	Name        string
	Description string
	Flags       []Flag
}

// Flag represents a command line flag
type Flag struct {
	Name        string
	Short       string
	Description string
	Default     string
	Required    bool
}

// GetAvailableScanners returns all available scanner types
func GetAvailableScanners() []Scanner {
	return []Scanner{
		{
			Name:        "sqli",
			Description: "SQL Injection scanner",
			Flags: []Flag{
				{Name: "url", Short: "u", Description: "Target URL or file containing URLs", Required: true},
				{Name: "payloads", Short: "p", Description: "Payload file path", Required: true},
				{Name: "threads", Short: "t", Description: "Number of concurrent threads", Default: "10"},
				{Name: "timeout", Short: "T", Description: "Request timeout in seconds", Default: "10"},
				{Name: "delay", Short: "d", Description: "Delay between requests in milliseconds", Default: "0"},
				{Name: "cookie", Short: "c", Description: "Cookie header value"},
				{Name: "user-agent", Short: "ua", Description: "Custom User-Agent header"},
				{Name: "proxy", Short: "x", Description: "Proxy URL (http://host:port)"},
				{Name: "output", Short: "o", Description: "Output file for results"},
				{Name: "verbose", Short: "v", Description: "Enable verbose output", Default: "false"},
				{Name: "threshold", Short: "th", Description: "Time threshold for time-based detection (seconds)", Default: "10"},
			},
		},
		{
			Name:        "xss",
			Description: "Cross-Site Scripting scanner",
			Flags: []Flag{
				{Name: "url", Short: "u", Description: "Target URL or file containing URLs", Required: true},
				{Name: "payloads", Short: "p", Description: "Payload file path", Required: true},
				{Name: "threads", Short: "t", Description: "Number of concurrent threads", Default: "10"},
				{Name: "timeout", Short: "T", Description: "Request timeout in seconds", Default: "10"},
				{Name: "delay", Short: "d", Description: "Delay between requests in milliseconds", Default: "0"},
				{Name: "cookie", Short: "c", Description: "Cookie header value"},
				{Name: "user-agent", Short: "ua", Description: "Custom User-Agent header"},
				{Name: "proxy", Short: "x", Description: "Proxy URL (http://host:port)"},
				{Name: "output", Short: "o", Description: "Output file for results"},
				{Name: "verbose", Short: "v", Description: "Enable verbose output", Default: "false"},
				{Name: "dom", Short: "D", Description: "Enable DOM-based XSS detection", Default: "false"},
			},
		},
		{
			Name:        "or",
			Description: "Open Redirect scanner",
			Flags: []Flag{
				{Name: "url", Short: "u", Description: "Target URL or file containing URLs", Required: true},
				{Name: "payloads", Short: "p", Description: "Payload file path", Required: true},
				{Name: "threads", Short: "t", Description: "Number of concurrent threads", Default: "10"},
				{Name: "timeout", Short: "T", Description: "Request timeout in seconds", Default: "10"},
				{Name: "delay", Short: "d", Description: "Delay between requests in milliseconds", Default: "0"},
				{Name: "cookie", Short: "c", Description: "Cookie header value"},
				{Name: "user-agent", Short: "ua", Description: "Custom User-Agent header"},
				{Name: "proxy", Short: "x", Description: "Proxy URL (http://host:port)"},
				{Name: "output", Short: "o", Description: "Output file for results"},
				{Name: "verbose", Short: "v", Description: "Enable verbose output", Default: "false"},
			},
		},
		{
			Name:        "lfi",
			Description: "Local File Inclusion scanner",
			Flags: []Flag{
				{Name: "url", Short: "u", Description: "Target URL or file containing URLs", Required: true},
				{Name: "payloads", Short: "p", Description: "Payload file path", Required: true},
				{Name: "threads", Short: "t", Description: "Number of concurrent threads", Default: "10"},
				{Name: "timeout", Short: "T", Description: "Request timeout in seconds", Default: "10"},
				{Name: "delay", Short: "d", Description: "Delay between requests in milliseconds", Default: "0"},
				{Name: "cookie", Short: "c", Description: "Cookie header value"},
				{Name: "user-agent", Short: "ua", Description: "Custom User-Agent header"},
				{Name: "proxy", Short: "x", Description: "Proxy URL (http://host:port)"},
				{Name: "output", Short: "o", Description: "Output file for results"},
				{Name: "verbose", Short: "v", Description: "Enable verbose output", Default: "false"},
				{Name: "depth", Short: "dp", Description: "Directory traversal depth", Default: "5"},
			},
		},
		{
			Name:        "crlf",
			Description: "CRLF Injection scanner",
			Flags: []Flag{
				{Name: "url", Short: "u", Description: "Target URL or file containing URLs", Required: true},
				{Name: "payloads", Short: "p", Description: "Payload file path", Required: true},
				{Name: "threads", Short: "t", Description: "Number of concurrent threads", Default: "10"},
				{Name: "timeout", Short: "T", Description: "Request timeout in seconds", Default: "10"},
				{Name: "delay", Short: "d", Description: "Delay between requests in milliseconds", Default: "0"},
				{Name: "cookie", Short: "c", Description: "Cookie header value"},
				{Name: "user-agent", Short: "ua", Description: "Custom User-Agent header"},
				{Name: "proxy", Short: "x", Description: "Proxy URL (http://host:port)"},
				{Name: "output", Short: "o", Description: "Output file for results"},
				{Name: "verbose", Short: "v", Description: "Enable verbose output", Default: "false"},
			},
		},
	}
}

// PrintMainHelp displays the main help message
func PrintMainHelp() {
	banner := `
     ____           ____  ___                
    |    |    _____ \   \/  /  ______
    |    |   /     \ \     /  /  ___/
    |    |__(   O  / /     \  \___  \
    |_______/\____/ /___/\  \ /_____/ 
                          \_/                 
`
	fmt.Printf("%s%s%s\n", Color(Purple, ""), banner, Color(Reset, ""))
	fmt.Printf("%sLoxs - Advanced Web Vulnerability Scanner%s\n\n", Color(Bold, ""), Color(Reset, ""))
	
	fmt.Printf("%sUsage:%s\n", Color(Yellow, ""), Color(Reset, ""))
	fmt.Printf("  loxs <scanner> [flags]\n\n")
	
	fmt.Printf("%sAvailable Scanners:%s\n", Color(Yellow, ""), Color(Reset, ""))
	scanners := GetAvailableScanners()
	for _, scanner := range scanners {
		fmt.Printf("  %s%-6s%s %s\n", Color(Green, ""), scanner.Name, Color(Reset, ""), scanner.Description)
	}
	
	fmt.Printf("\n%sExamples:%s\n", Color(Yellow, ""), Color(Reset, ""))
	fmt.Printf("  loxs sqli -u https://example.com/page?id=1\n")
	fmt.Printf("  loxs xss -u urls.txt -t 20 -v\n")
	fmt.Printf("  loxs or -u https://example.com -o results.json\n")
	
	fmt.Printf("\n%sGlobal Options:%s\n", Color(Yellow, ""), Color(Reset, ""))
	fmt.Printf("  -h, -help     Show help information\n")
	fmt.Printf("  -version      Show version information\n")
	
	fmt.Printf("\nFor scanner-specific help: loxs <scanner> -h\n")
}

// PrintScannerHelp displays help for a specific scanner
func PrintScannerHelp(scannerName string) {
	scanners := GetAvailableScanners()
	
	var targetScanner *Scanner
	for _, scanner := range scanners {
		if scanner.Name == scannerName {
			targetScanner = &scanner
			break
		}
	}
	
	if targetScanner == nil {
		fmt.Printf("%sError: Unknown scanner '%s'%s\n", Color(Red, ""), scannerName, Color(Reset, ""))
		fmt.Printf("Available scanners: %s\n", strings.Join(getScannerNames(), ", "))
		return
	}
	
	fmt.Printf("%s%s Scanner Help%s\n", Color(Bold, ""), strings.ToUpper(targetScanner.Name), Color(Reset, ""))
	fmt.Printf("%s\n\n", targetScanner.Description)
	
	fmt.Printf("%sUsage:%s\n", Color(Yellow, ""), Color(Reset, ""))
	fmt.Printf("  loxs %s [flags]\n\n", targetScanner.Name)
	
	fmt.Printf("%sFlags:%s\n", Color(Yellow, ""), Color(Reset, ""))
	
	for _, flag := range targetScanner.Flags {
		flagStr := fmt.Sprintf("-%s", flag.Short)
		if flag.Name != flag.Short {
			flagStr += fmt.Sprintf(", -%s", flag.Name)
		}
		
		required := ""
		if flag.Required {
			required = fmt.Sprintf(" %s(required)%s", Color(Red, ""), Color(Reset, ""))
		}
		
		defaultVal := ""
		if flag.Default != "" && flag.Default != "false" {
			defaultVal = fmt.Sprintf(" %s[default: %s]%s", Color(Cyan, ""), flag.Default, Color(Reset, ""))
		}
		
		fmt.Printf("  %-20s %s%s%s\n", flagStr, flag.Description, required, defaultVal)
	}
	
	fmt.Printf("\n%sExamples:%s\n", Color(Yellow, ""), Color(Reset, ""))
	switch targetScanner.Name {
	case "sqli":
		fmt.Printf("  loxs sqli -u https://example.com/page?id=1\n")
		fmt.Printf("  loxs sqli -u urls.txt -t 20 -th 5 -v\n")
		fmt.Printf("  loxs sqli -u https://example.com -c \"session=abc123\" -o results.json\n")
	case "xss":
		fmt.Printf("  loxs xss -u https://example.com/search?q=test\n")
		fmt.Printf("  loxs xss -u urls.txt -D -t 15\n")
		fmt.Printf("  loxs xss -u https://example.com -p custom_xss.txt\n")
	case "or":
		fmt.Printf("  loxs or -u https://example.com/redirect?url=\n")
		fmt.Printf("  loxs or -u urls.txt -t 10 -v\n")
	case "lfi":
		fmt.Printf("  loxs lfi -u https://example.com/page?file=\n")
		fmt.Printf("  loxs lfi -u urls.txt -dp 10 -t 20\n")
	case "crlf":
		fmt.Printf("  loxs crlf -u https://example.com/redirect?url=\n")
		fmt.Printf("  loxs crlf -u urls.txt -v\n")
	}
}

// PrintVersion displays version information
func PrintVersion() {
	fmt.Printf("Loxs v%s\n", LatestVersion)
	fmt.Printf("Authors: %s\n", strings.Join(Authors, ", "))
}

// getScannerNames returns a slice of scanner names
func getScannerNames() []string {
	scanners := GetAvailableScanners()
	names := make([]string, len(scanners))
	for i, scanner := range scanners {
		names[i] = scanner.Name
	}
	return names
}

// IsValidScanner checks if a scanner name is valid
func IsValidScanner(name string) bool {
	for _, validName := range getScannerNames() {
		if validName == name {
			return true
		}
	}
	return false
}
