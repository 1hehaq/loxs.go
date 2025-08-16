package loxs

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsNewOrOld(t *testing.T) {
	tests := []struct {
		name           string
		latestVersion  string
		expectedResult string
	}{
		{"Outdated version", "1.1", "outdated"},
		{"Same version", "1.0", "latest"},
		{"Older version", "0.9", "latest"},
	}

	for _, tt := range tests {
		got := IsNewOrOld(tt.latestVersion)
		if got != tt.expectedResult {
			Status(ERRO, Color(Red, tt.name+" failed"))
			t.Fatalf("IsNewOrOld(%q) = %q, want %q", tt.latestVersion, got, tt.expectedResult)
		}
	}

	Status(INFO, Color(Green, "IsNewOrOld tests passed"))
}

func TestGetLatestVersion(t *testing.T) {
	mockResponse := `{"tag_name": "2.0"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(mockResponse))
	}))
	defer server.Close()

	originalHTTPGet := httpGet
	httpGet = func(url string) (*http.Response, error) {
		return http.Get(server.URL)
	}
	defer func() { httpGet = originalHTTPGet }()

	version, err := GetLatestVersion()
	if err != nil {
		Status(ERRO, Color(Red, "GetLatestVersion network test failed"))
		t.Fatalf("unexpected error: %v", err)
	}

	if version != "2.0" {
		Status(ERRO, Color(Red, "GetLatestVersion parsing test failed"))
		t.Fatalf("got %q, want %q", version, "2.0")
	}

	Status(INFO, Color(Green, "GetLatestVersion test passed"))
}
