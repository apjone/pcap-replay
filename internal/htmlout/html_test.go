package htmlout

import (
	"regexp"
	"strings"
	"testing"

	"github.com/apjone/pcap-replay/internal/scene"
)

func TestHostileTextIsEscaped(t *testing.T) {
	evil := `</script><script>alert(1)</script>`
	s := &scene.Scene{Title: evil, Frames: 1, FPS: 30, Bins: [][]int64{{}}, Captions: []scene.Caption{{Text: evil}}, FrameCap: []int{0},
		Nodes: []scene.Node{{Label: evil}}}
	b, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if strings.Contains(out, "alert(1)</script>") || strings.Count(out, "<script") != 2 {
		t.Errorf("hostile text was not escaped")
	}
	if !strings.Contains(out, "&lt;/script&gt;") {
		t.Errorf("title not HTML-escaped")
	}
}

func TestRedactRule(t *testing.T) {
	r, err := scene.ParseRule(`camera-[0-9a-f]{6,}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Re.ReplaceAllString("seen Camera-a1b2c3d4 here", r.Repl); got != "seen ***** here" {
		t.Errorf("got %q", got)
	}
	if _, err := scene.ParseRule(`([`); err == nil {
		t.Error("expected error for bad regex")
	}
	_ = regexp.MustCompile
}
