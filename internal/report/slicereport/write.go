package slicereport

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/exey/archscope/internal/result"
)

// Write builds s for res and writes it into dir as "<project>-<id>.<format>";
// format is "html" or "md". It returns the path.
func Write(res *result.AnalysisResult, s Slice, o Options, dir, format string) (string, error) {
	doc := s.Build(res, o)
	var out string
	switch format {
	case "html":
		out = RenderHTML(res, s.ID(), doc)
	case "md":
		out = RenderMarkdown(res, doc)
	default:
		return "", fmt.Errorf("a slice report has no %q format (want html or md)", format)
	}
	path := filepath.Join(dir, fileName(res, s.ID())+"."+format)
	return path, os.WriteFile(path, []byte(out), 0o644)
}
