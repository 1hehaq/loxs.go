package loxs

import (
	"encoding/json"
	"io"
	"net/http"
)

var (
	LatestVersion = "1.0"
	httpGet       = http.Get
)

func GetLatestVersion() (string, error) {
	response, err := httpGet("https://api.github.com/repos/coffinxp/loxs/releases/latest")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}

	var release struct {
		TagName string `json:"tag_name"`
	}
	_ = json.Unmarshal(body, &release)
	return release.TagName, nil
}

func IsNewOrOld(latestVersion string) string {
	if latestVersion > LatestVersion {
		return "outdated"
	}
	return "latest"
}