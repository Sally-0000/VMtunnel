package mcp

import (
	_ "embed"
	"strings"
)

//go:embed analysis_guidance.md
var analysisGuidanceFile string

var analysisGuidance = strings.TrimSpace(analysisGuidanceFile)
