// Package scene turns an analysis into everything a renderer needs to draw:
// layout, per-frame traffic, captions, timeline and summary. Both the HTML
// player and the MP4 renderer draw from the same Scene, so they agree.
package scene

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/apjone/pcap-replay/internal/analysis"
	"github.com/apjone/pcap-replay/internal/fonts"
)

// Logical canvas size; renderers scale it.
const (
	W, H   = 1920, 1080
	JX, JY = 700, 500
	TLX0   = 300
	TLX1   = 1810
)

// Text colours.
var (
	TXT    = analysis.RGB{226, 232, 240}
	MUT    = analysis.RGB{148, 163, 184}
	DIM    = analysis.RGB{71, 85, 105}
	BORDER = analysis.RGB{31, 42, 68}
)

// Line is a line of text on a card.
type Line struct {
	Text  string       `json:"t"`
	Color analysis.RGB `json:"c"`
	Size  string       `json:"s"` // "title", "body", "small"
}

// Node is a drawn endpoint.
type Node struct {
	Label    string       `json:"label"`
	Sub      string       `json:"sub"`
	Color    analysis.RGB `json:"color"`
	Internal bool         `json:"internal"`
	X        int          `json:"x"`
	Y        int          `json:"y"`
}

// Caption is a caption text with its outline colour.
type Caption struct {
	Text  string       `json:"t"`
	Color analysis.RGB `json:"c"`
}

// Bar is an event span on the timeline.
type Bar struct {
	X0    int          `json:"x0"`
	X1    int          `json:"x1"`
	Color analysis.RGB `json:"c"`
}

// Label is a timeline event label.
type Label struct {
	X     int          `json:"x"`
	Row   int          `json:"row"`
	Text  string       `json:"t"`
	Color analysis.RGB `json:"c"`
}

// Scene is the full description of the replay.
type Scene struct {
	Version   string    `json:"version"`
	FPS       int       `json:"fps"`
	Frames    int       `json:"frames"`
	T0        float64   `json:"t0"`
	BinSec    float64   `json:"binSec"`
	Speed     float64   `json:"speed"`
	Title     string    `json:"title"`
	Subtitle  string    `json:"subtitle"`
	Cards     bool      `json:"cards"`
	Intro     []Line    `json:"intro"`
	Summary   []Line    `json:"summary"`
	HostLabel string    `json:"hostLabel"`
	HostSub   string    `json:"hostSub"`
	Nodes     []Node    `json:"nodes"`
	Bins      [][]int64 `json:"bins"` // per frame: node, out, in, node, out, in, ...
	Captions  []Caption `json:"captions"`
	FrameCap  []int     `json:"frameCap"`
	StripInt  []int     `json:"stripInt"` // bar heights in px, one per timeline pixel
	StripLan  []int     `json:"stripLan"`
	Bars      []Bar     `json:"bars"`
	Labels    []Label   `json:"labels"`
	Ticks     []int     `json:"ticks"`
}

// Options for building a scene.
type Options struct {
	Label, Sublabel, Title string
	HostIP                 string
	HideHostIP             bool
	Seconds                float64
	FPS                    int
	Cards                  bool
	Redact                 []Rule
	RedactionNote          string
	Version                string
}

// Rule replaces matches of a pattern.
type Rule struct {
	Re   *regexp.Regexp
	Repl string
}

// ParseRule parses "REGEX=TEXT" (TEXT defaults to *****).
func ParseRule(s string) (Rule, error) {
	pat, repl, ok := strings.Cut(s, "=")
	if !ok {
		repl = "*****"
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		return Rule{}, fmt.Errorf("bad --redact pattern %q: %w", pat, err)
	}
	return Rule{re, repl}, nil
}

func clock(t float64) string { return time.Unix(int64(t), 0).UTC().Format("15:04:05") }

// Build lays out the scene.
func Build(r *analysis.Result, o Options) *Scene {
	total := r.T1 - r.T0
	if total <= 0 {
		total = 1
	}
	nf := int(o.Seconds * float64(o.FPS))
	if nf < 1 {
		nf = 1
	}
	bin := total / float64(nf)
	speed := bin * float64(o.FPS)
	s := &Scene{Version: o.Version, FPS: o.FPS, Frames: nf, T0: r.T0, BinSec: bin, Speed: speed, Cards: o.Cards}

	// per-frame bins
	type io2 struct{ o, i int64 }
	frames := make([]map[int]*io2, nf)
	for _, rec := range r.Records {
		f := int((rec.TS - r.T0) / bin)
		if f >= nf {
			f = nf - 1
		}
		if frames[f] == nil {
			frames[f] = map[int]*io2{}
		}
		v := frames[f][int(rec.Group)]
		if v == nil {
			v = &io2{}
			frames[f][int(rec.Group)] = v
		}
		if rec.Out {
			v.o += int64(rec.Len)
		} else {
			v.i += int64(rec.Len)
		}
	}
	s.Bins = make([][]int64, nf)
	for f, m := range frames {
		ks := make([]int, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Ints(ks)
		row := make([]int64, 0, 3*len(ks))
		for _, k := range ks {
			row = append(row, int64(k), m[k].o, m[k].i)
		}
		s.Bins[f] = row
	}

	// nodes and layout
	ext := r.Nodes[:r.NumExt]
	ints := r.Nodes[r.NumExt:]
	for i, g := range r.Nodes {
		n := Node{Label: g.Label, Sub: g.Sub, Color: g.Color, Internal: g.Internal}
		if i < r.NumExt {
			// even vertical spacing along an elliptical arc, so labels never stack
			cnt := len(ext)
			span := math.Min(580, 120*float64(cnt-1))
			dy := 0.0
			if cnt > 1 {
				dy = -span/2 + span*float64(i)/float64(cnt-1)
			}
			n.Y = int(JY + dy)
			n.X = int(JX + 870*math.Sqrt(math.Max(0, 1-(dy/340)*(dy/340))))
		} else {
			j := i - r.NumExt
			m := len(ints)
			step := 250.0
			if m > 2 {
				step = 190
			}
			n.X, n.Y = 230, int(JY+(float64(j)-float64(m-1)/2)*step)
		}
		s.Nodes = append(s.Nodes, n)
	}

	// titles
	s.HostLabel = o.Label
	switch {
	case o.Sublabel != "":
		s.HostSub = o.Sublabel
	case !o.HideHostIP && o.HostIP != o.Label:
		s.HostSub = o.HostIP
	}
	date := time.Unix(int64(r.T0), 0).UTC().Format("2006-01-02")
	s.Title = o.Title
	if s.Title == "" {
		s.Title = o.Label + " traffic, replayed"
	}
	if speed >= 1.5 {
		s.Subtitle = fmt.Sprintf("Every packet to or from %s · capture %s · %s at %.0f× speed", o.Label, date, analysis.HumanDuration(total), speed)
	} else {
		s.Subtitle = fmt.Sprintf("Every packet to or from %s · capture %s · %s", o.Label, date, analysis.HumanDuration(total))
	}
	introTitle := o.Title
	if introTitle == "" {
		introTitle = "Where does " + o.Label + " send its traffic?"
	}
	s.Intro = []Line{{introTitle, TXT, "title"}, {strings.Replace(s.Subtitle, "Every packet", "A capture of every packet", 1), MUT, "body"}}
	if o.RedactionNote != "" {
		s.Intro = append(s.Intro, Line{o.RedactionNote, DIM, "small"})
	}

	// timeline strips
	w := TLX1 - TLX0
	sInt, sLan := make([]float64, w), make([]float64, w)
	for f, row := range s.Bins {
		x := f * w / nf
		for k := 0; k < len(row); k += 3 {
			v := float64(row[k+1] + row[k+2])
			if r.Nodes[row[k]].Internal {
				sLan[x] += v
			} else {
				sInt[x] += v
			}
		}
	}
	peak := 1.0
	for i := range sInt {
		peak = math.Max(peak, math.Max(sInt[i], sLan[i]))
	}
	bh := func(v, mx float64) int {
		if v <= 0 {
			return 0
		}
		return int(math.Max(1, mx*math.Log10(1+v)/math.Log10(1+peak)))
	}
	s.StripInt, s.StripLan = make([]int, w), make([]int, w)
	for i := range sInt {
		s.StripInt[i], s.StripLan[i] = bh(sInt[i], 52), bh(sLan[i], 40)
	}
	tx := func(t float64) int { return TLX0 + int((t-r.T0)/total*float64(w)) }
	for _, step := range []float64{10, 30, 60, 300, 600, 1800, 3600, 7200, 21600, 86400, 604800} {
		if total/step <= 12 {
			for t := math.Ceil(r.T0/step) * step; t <= r.T1; t += step {
				s.Ticks = append(s.Ticks, tx(t))
			}
			break
		}
	}

	// events → bars, labels, captions
	minSpan := 2.5 * speed
	evs := r.Events
	order := make([]int, len(evs))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return evs[order[a]].Prio > evs[order[b]].Prio })
	for _, i := range order {
		e := evs[i]
		x0, x1 := tx(e.Start), tx(e.End)
		if x1 < x0+2 {
			x1 = x0 + 2
		}
		s.Bars = append(s.Bars, Bar{x0, x1, e.Color})
	}
	sort.SliceStable(order, func(a, b int) bool { return evs[order[a]].Prio < evs[order[b]].Prio })
	var rows [2][][2]float64
	for _, i := range order {
		e := evs[i]
		if e.Short == "" {
			continue
		}
		lw := fonts.Width(fonts.Regular, 16, e.Short)
		x := float64(tx(e.Start))
		for ri := range rows {
			lx := math.Min(x+4, TLX1-lw)
			free := true
			for _, sp := range rows[ri] {
				if !(lx > sp[1]+8 || lx+lw < sp[0]-8) {
					free = false
					break
				}
			}
			if free {
				rows[ri] = append(rows[ri], [2]float64{lx, lx + lw})
				s.Labels = append(s.Labels, Label{int(lx), ri, e.Short, e.Color})
				break
			}
		}
	}
	capIdx := map[Caption]int{}
	addCap := func(c Caption) int {
		if i, ok := capIdx[c]; ok {
			return i
		}
		capIdx[c] = len(s.Captions)
		s.Captions = append(s.Captions, c)
		return capIdx[c]
	}
	s.FrameCap = make([]int, nf)
	for f := 0; f < nf; f++ {
		now := r.T0 + float64(f+1)*bin
		best := -1
		for i, e := range evs {
			end := math.Max(e.End, e.Start+minSpan)
			if e.Start <= now && now-bin <= end {
				if best < 0 || e.Prio < evs[best].Prio || (e.Prio == evs[best].Prio && e.Start > evs[best].Start) {
					best = i
				}
			}
		}
		if best >= 0 {
			s.FrameCap[f] = addCap(Caption{evs[best].Caption, evs[best].Color})
			continue
		}
		var nb, lb float64
		row := s.Bins[f]
		for k := 0; k < len(row); k += 3 {
			v := float64(row[k+1] + row[k+2])
			if r.Nodes[row[k]].Internal {
				lb += v
			} else {
				nb += v
			}
		}
		txt := "Traffic in progress"
		switch {
		case lb > 0 && nb == 0:
			txt = "Traffic on the Internal Network only"
		case nb/bin < 2000 && lb/bin < 2000:
			txt = "Background traffic only"
		}
		s.FrameCap[f] = addCap(Caption{txt, BORDER})
	}

	// summary card
	var eo, ei, lo, li int64
	for _, g := range ext {
		eo += g.Out
		ei += g.In
	}
	for _, g := range ints {
		lo += g.Out
		li += g.In
	}
	hb := func(v int64) string { return analysis.HumanBytes(float64(v)) }
	s.Summary = []Line{{"What the capture shows", TXT, "title"},
		{fmt.Sprintf("Internet: %s sent, %s received, %d destination groups", hb(eo), hb(ei), len(ext)), analysis.Amber, "body"}}
	top := append([]*analysis.Group(nil), ext...)
	sort.SliceStable(top, func(i, j int) bool { return top[i].Out+top[i].In > top[j].Out+top[j].In })
	if len(top) > 3 {
		top = top[:3]
	}
	if len(top) > 0 {
		var parts []string
		for _, g := range top {
			parts = append(parts, fmt.Sprintf("%s (%s)", g.Label, hb(g.Out+g.In)))
		}
		s.Summary = append(s.Summary, Line{"Largest: " + strings.Join(parts, ", "), analysis.Cyan, "body"})
	}
	s.Summary = append(s.Summary, Line{fmt.Sprintf("Internal Network: %s sent, %s received", hb(lo), hb(li)), analysis.Green, "body"})
	var flags []string
	if r.Scans > 0 {
		pl := ""
		if r.Scans > 1 {
			pl = "s"
		}
		flags = append(flags, fmt.Sprintf("%d port scan%s", r.Scans, pl))
	}
	for _, e := range evs {
		if e.Short == "DNS failing" {
			flags = append(flags, "DNS failures")
			break
		}
	}
	for _, b := range r.Beacons {
		flags = append(flags, fmt.Sprintf("beaconing to %s every ~%.0f s", b.Label, b.Interval))
	}
	if r.HTTPSeen {
		flags = append(flags, "plain HTTP used")
	}
	if len(r.DNSTo) > 0 {
		flags = append(flags, "DNS sent straight to "+strings.Join(r.DNSTo, ", "))
	}
	if len(flags) > 0 {
		s.Summary = append(s.Summary, Line{"Watch: " + strings.Join(flags, "; "), analysis.Red, "body"})
	}
	s.Summary = append(s.Summary, Line{"Judged on destinations, timing and volume (IP bytes). Encrypted contents were not inspected.", DIM, "small"})

	s.redact(o.Redact)
	return s
}

func (s *Scene) redact(rules []Rule) {
	if len(rules) == 0 {
		return
	}
	R := func(t *string) {
		for _, r := range rules {
			*t = r.Re.ReplaceAllString(*t, r.Repl)
		}
	}
	for _, p := range []*string{&s.Title, &s.Subtitle, &s.HostLabel, &s.HostSub} {
		R(p)
	}
	for i := range s.Intro {
		R(&s.Intro[i].Text)
	}
	for i := range s.Summary {
		R(&s.Summary[i].Text)
	}
	for i := range s.Nodes {
		R(&s.Nodes[i].Label)
		R(&s.Nodes[i].Sub)
	}
	for i := range s.Captions {
		R(&s.Captions[i].Text)
	}
	for i := range s.Labels {
		R(&s.Labels[i].Text)
	}
}

// Clock returns the UTC clock text for frame f.
func (s *Scene) Clock(f int) string { return clock(s.T0+float64(f+1)*s.BinSec) + " UTC" }
