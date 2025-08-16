package loxs

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
	"math/rand"
)

type SQLiScanner struct {
	client     *http.Client
	userAgents []string
	timeout    time.Duration
	retries    int
	maxWorkers int
	threshold  time.Duration
}

type ScanJob struct {
	URL     string
	Payload string
}

type ScanResult struct {
	URL          string
	Payload      string
	IsVulnerable bool
	ResponseTime time.Duration
	StatusCode   int
	Error        error
	Timestamp    time.Time
}

type ScanProgress struct {
	TotalScanned   int
	TotalFound     int
	VulnerableURLs []string
	CurrentURL     string
	CurrentPayload string
	StartTime      time.Time
	ElapsedTime    time.Duration
}

type ScanConfig struct {
	URLs     []string
	Payloads []string
	Cookie   string
	Context  context.Context
}

func NewSQLiScanner(maxWorkers int, timeout time.Duration, retries int) *SQLiScanner {
	transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		DisableKeepAlives:   false,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	return &SQLiScanner{
		client:     client,
		userAgents: userAgents,
		timeout:    timeout,
		retries:    retries,
		maxWorkers: maxWorkers,
		threshold:  10 * time.Second,
	}
}

func (s *SQLiScanner) Scan(config ScanConfig, progressCallback func(ScanProgress), resultCallback func(ScanResult)) error {
	if config.Context == nil {
		config.Context = context.Background()
	}

	startTime := time.Now()
	totalJobs := len(config.URLs) * len(config.Payloads)

	workChan := make(chan ScanJob, totalJobs)
	resultChan := make(chan ScanResult, s.maxWorkers)

	var wg sync.WaitGroup

	for i := 0; i < s.maxWorkers; i++ {
		wg.Add(1)
		go s.worker(config.Context, workChan, config.Cookie, resultChan, &wg)
	}

	go func() {
		defer close(workChan)
		for _, targetURL := range config.URLs {
			for _, payload := range config.Payloads {
				select {
				case workChan <- ScanJob{URL: targetURL, Payload: payload}:
				case <-config.Context.Done():
					return
				}
			}
		}
	}()

	go s.processResults(config.Context, resultChan, totalJobs, startTime, progressCallback, resultCallback)

	wg.Wait()
	close(resultChan)

	return nil
}

func (s *SQLiScanner) worker(ctx context.Context, jobs <-chan ScanJob, cookie string, results chan<- ScanResult, wg *sync.WaitGroup) {
	defer wg.Done()

	for {
		select {
		case job, ok := <-jobs:
			if !ok {
				return
			}
			result := s.testPayload(ctx, job.URL, job.Payload, cookie)
			select {
			case results <- result:
			case <-ctx.Done():
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *SQLiScanner) testPayload(ctx context.Context, baseURL, payload, cookie string) ScanResult {
	targetURL := fmt.Sprintf("%s%s", baseURL, url.QueryEscape(payload))

	result := ScanResult{
		URL:       targetURL,
		Payload:   payload,
		Timestamp: time.Now(),
	}

	startTime := time.Now()

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		result.Error = err
		return result
	}

	req.Header.Set("User-Agent", s.userAgents[rand.Intn(len(s.userAgents))])
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "close")

	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}

	var resp *http.Response
	var lastErr error

	for attempt := 0; attempt <= s.retries; attempt++ {
		resp, lastErr = s.client.Do(req)
		if lastErr == nil {
			break
		}

		if attempt < s.retries {
			backoffDuration := time.Duration(attempt+1) * 300 * time.Millisecond
			select {
			case <-time.After(backoffDuration):
				continue
			case <-ctx.Done():
				result.Error = ctx.Err()
				return result
			}
		}
	}

	result.ResponseTime = time.Since(startTime)

	if lastErr != nil {
		result.Error = lastErr
		return result
	}

	if resp != nil {
		result.StatusCode = resp.StatusCode
		resp.Body.Close()
	}

	if result.ResponseTime >= s.threshold {
		result.IsVulnerable = true
	}

	return result
}

func (s *SQLiScanner) processResults(ctx context.Context, results <-chan ScanResult, totalJobs int, startTime time.Time, progressCallback func(ScanProgress), resultCallback func(ScanResult)) {
	var (
		processed      int
		found          int
		vulnerableURLs []string
		mu             sync.Mutex
	)

	for {
		select {
		case result, ok := <-results:
			if !ok {
				return
			}

			mu.Lock()
			processed++
			if result.IsVulnerable {
				found++
				vulnerableURLs = append(vulnerableURLs, result.URL)
			}

			progress := ScanProgress{
				TotalScanned:   processed,
				TotalFound:     found,
				VulnerableURLs: make([]string, len(vulnerableURLs)),
				CurrentURL:     result.URL,
				CurrentPayload: result.Payload,
				StartTime:      startTime,
				ElapsedTime:    time.Since(startTime),
			}
			copy(progress.VulnerableURLs, vulnerableURLs)
			mu.Unlock()

			if resultCallback != nil {
				resultCallback(result)
			}

			if progressCallback != nil {
				progressCallback(progress)
			}

		case <-ctx.Done():
			return
		}
	}
}

// func (s *SQLiScanner) getRandomUserAgent() string {
// 	if len(s.userAgents) == 0 {
// 		return "loxs/2.0"
// 	}

// 	idx := int(time.Now().UnixNano()) % len(s.userAgents)
// 	return s.userAgents[idx]
// }

func (s *SQLiScanner) SetThreshold(threshold time.Duration) {
	s.threshold = threshold
}

func (s *SQLiScanner) SetUserAgents(agents []string) {
	s.userAgents = agents
}