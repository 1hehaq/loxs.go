package loxs

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestColors(t *testing.T) {
	colorTests := []struct {
		name  string
		style lipgloss.Style
	}{
		{"Blue", Blue},
		{"Green", Green},
		{"Yellow", Yellow},
		{"Red", Red},
		{"Purple", Purple},
		{"Cyan", Cyan},
		{"Bold", Bold},
		{"Italic", Italic},
		{"Reset", Reset},
		{"RedBg", RedBg},
	}

	for _, ct := range colorTests {
		output := Color(ct.style, ct.name+" Sample Text")
		t.Logf("%s: %s", ct.name, output)
	}
}