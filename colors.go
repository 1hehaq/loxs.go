package loxs

import (
	"github.com/charmbracelet/lipgloss"
)

var (
	Blue   = lipgloss.NewStyle().Foreground(lipgloss.Color("#0000FF"))
	Green  = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF00"))
	Yellow = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFFF00"))
	Red    = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF0000"))
	Purple = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF00FF"))
	Cyan   = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FFFF"))

	RedBg = lipgloss.NewStyle().Background(lipgloss.Color("#FF0000"))
	GreenBg = lipgloss.NewStyle().Background(lipgloss.Color("#00FF00"))
	BlueBg = lipgloss.NewStyle().Background(lipgloss.Color("#0000FF"))
	CyanBg = lipgloss.NewStyle().Background(lipgloss.Color("#00FFFF"))
	PurpleBg = lipgloss.NewStyle().Background(lipgloss.Color("#FF00FF"))
	YellowBg = lipgloss.NewStyle().Background(lipgloss.Color("#FFFF00"))

	Bold   = lipgloss.NewStyle().Bold(true)
	Italic = lipgloss.NewStyle().Italic(true)
	
	Reset  = lipgloss.NewStyle().UnsetForeground().UnsetBackground().Bold(false).Italic(false)
)

func Color(style lipgloss.Style, text string) string {
	return style.Render(text)
}