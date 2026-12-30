// Package htmlout writes a Scene as a single self-contained HTML player.
package htmlout

import (
	_ "embed"
	"encoding/json"
	"html"
	"os"
	"strings"

	"github.com/apjone/pcap-replay/internal/scene"
)

//go:embed player.html
var player string

// Render returns the HTML document for s.
func Render(s *scene.Scene) ([]byte, error) {
	data, err := json.Marshal(s) // escapes <, > and & so the JSON is safe inside <script>
	if err != nil {
		return nil, err
	}
	r := strings.NewReplacer("{{TITLE}}", html.EscapeString(s.Title), "{{VERSION}}", html.EscapeString(s.Version), "{{SCENE}}", string(data))
	return []byte(r.Replace(player)), nil
}

// Write renders s to path.
func Write(s *scene.Scene, path string) error {
	b, err := Render(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
