// Package mp4out renders a Scene to an H.264 MP4 by piping frames to ffmpeg.
package mp4out

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"os/exec"

	"github.com/apjone/pcap-replay/internal/analysis"
	"github.com/apjone/pcap-replay/internal/fonts"
	"github.com/apjone/pcap-replay/internal/scene"
)

var (
	bg     = analysis.RGB{11, 18, 32}
	panel  = analysis.RGB{17, 26, 46}
	inet   = analysis.RGB{13, 21, 38}
	hostBg = analysis.RGB{14, 40, 52}
)

// FindFFmpeg returns the ffmpeg to use.
func FindFFmpeg(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if p, err := exec.LookPath("ffmpeg"); err == nil {
		return p, nil
	}
	return "", errors.New("ffmpeg not found: install it (apt install ffmpeg, brew install ffmpeg, winget install ffmpeg) or pass --ffmpeg PATH")
}

type particle struct {
	node, dir int
	t, j, s   float64
}

// Write renders s to path at the given pixel size.
func Write(s *scene.Scene, path string, width, height int, ffmpeg string, progress io.Writer) error {
	cmd := exec.Command(ffmpeg, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgba",
		"-s", fmt.Sprintf("%dx%d", width, height), "-r", fmt.Sprint(s.FPS), "-i", "-",
		"-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p", "-movflags", "+faststart", path)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	werr := render(s, width, height, in, progress)
	in.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("ffmpeg: %w", err)
	}
	return werr
}

func lineFont(l scene.Line) (fonts.Style, float64) {
	switch l.Size {
	case "title":
		return fonts.Bold, 40
	case "small":
		return fonts.Regular, 16
	}
	return fonts.Regular, 20
}

func card(c *canvas, lines []scene.Line, alpha float64) {
	c.rect(0, 0, 1920, 1080, bg)
	y := 540 - float64(len(lines))*34
	for _, l := range lines {
		st, sz := lineFont(l)
		c.text(960, y, l.Text, st, sz, blend(l.Color, bg, alpha), "ma")
		y += sz + 26
	}
}

func render(s *scene.Scene, W, H int, out io.Writer, progress io.Writer) error {
	fps := s.FPS
	emit := func(c *canvas) error { _, err := out.Write(c.img.Pix); return err }
	c := newCanvas(W, H)
	if s.Cards {
		n := fps * 3
		for i := 0; i < n; i++ {
			card(c, s.Intro, math.Min(1, math.Min(float64(i)/20, float64(n-i)/15)))
			if err := emit(c); err != nil {
				return err
			}
		}
	}
	base := newCanvas(W, H)
	drawBase(base, s)
	rng := rand.New(rand.NewSource(7))
	nn := len(s.Nodes)
	cum := make([][2]int64, nn)
	act := make([]float64, nn)
	var parts []particle
	rate := math.Max(s.BinSec, 1e-3)
	var netOut, lanOut int64
	for f := 0; f < s.Frames; f++ {
		row := s.Bins[f]
		for i := range act {
			act[i] *= 0.9
		}
		for k := 0; k < len(row); k += 3 {
			g, o, in := int(row[k]), row[k+1], row[k+2]
			cum[g][0] += o
			cum[g][1] += in
			if s.Nodes[g].Internal {
				lanOut += o
			} else {
				netOut += o
			}
			act[g] = math.Max(act[g], math.Min(1, math.Log10(1+float64(o+in)/rate)/6.2))
			for dir, v := range [2]int64{o, in} {
				if v <= 0 {
					continue
				}
				r := float64(v) / rate
				n := int(math.Max(1, math.Min(7, math.Floor(math.Log10(r+1)-0.8))))
				for p := 0; p < n; p++ {
					parts = append(parts, particle{g, dir, rng.Float64() * 0.15, rng.Float64()*28 - 14, 1.6 + math.Log10(r+1)*0.8})
				}
			}
		}
		copy(c.img.Pix, base.img.Pix)
		for i, nd := range s.Nodes {
			if a := act[i]; a > 0.01 {
				w := 2.0
				if a >= 0.3 {
					w = 3
				}
				c.line(scene.JX, scene.JY, float64(nd.X), float64(nd.Y), w, rgba(nd.Color, 150*a/255))
			}
		}
		keep := parts[:0]
		for _, p := range parts {
			nd := s.Nodes[p.node]
			sx, sy, ex, ey := float64(scene.JX), float64(scene.JY), float64(nd.X), float64(nd.Y)
			if p.dir == 1 {
				sx, sy, ex, ey = ex, ey, sx, sy
			}
			L := math.Max(1, math.Hypot(ex-sx, ey-sy))
			nx, ny := -(ey-sy)/L, (ex-sx)/L
			amp := p.j * math.Sin(math.Pi*p.t)
			px, py := sx+(ex-sx)*p.t+nx*amp, sy+(ey-sy)*p.t+ny*amp
			c.circle(px, py, p.s*2, rgba(nd.Color, 50.0/255))
			c.circle(px, py, p.s, rgba(nd.Color, 235.0/255))
			p.t += 0.045
			if p.t < 1 {
				keep = append(keep, p)
			}
		}
		if len(keep) > 4000 {
			keep = keep[len(keep)-4000:]
		}
		parts = keep
		for i, nd := range s.Nodes {
			x, y, a := float64(nd.X), float64(nd.Y), act[i]
			if a > 0.05 {
				c.circle(x, y, 11+18*a, rgba(nd.Color, 70*a/255))
			}
			c.circle(x, y, 12, rgba(nd.Color, 1))
			if cum[i][0]+cum[i][1] == 0 {
				c.circle(x, y, 10, rgba(scene.BORDER, 1))
			}
		}
		c.box(scene.JX-80, scene.JY-40, scene.JX+80, scene.JY+40, 14, hostBg, analysis.Cyan, 3)
		if s.HostSub != "" {
			c.text(scene.JX, scene.JY-8, s.HostLabel, fonts.Bold, 22, scene.TXT, "mm")
			c.text(scene.JX, scene.JY+16, s.HostSub, fonts.Mono, 16, scene.MUT, "mm")
		} else {
			c.text(scene.JX, scene.JY, s.HostLabel, fonts.Bold, 22, scene.TXT, "mm")
		}
		for i, nd := range s.Nodes {
			lit := cum[i][0]+cum[i][1] > 0
			stats := fmt.Sprintf("out %s · in %s", analysis.HumanBytes(float64(cum[i][0])), analysis.HumanBytes(float64(cum[i][1])))
			tc, mc, cc := scene.DIM, scene.DIM, scene.DIM
			if lit {
				tc, mc, cc = scene.TXT, scene.MUT, nd.Color
			}
			x, y := float64(nd.X), float64(nd.Y)
			if nd.Internal {
				c.text(x, y+28, nd.Label, fonts.Bold, 18, tc, "ma")
				c.text(x, y+52, nd.Sub, fonts.Regular, 16, mc, "ma")
				c.text(x, y+74, stats, fonts.Mono, 16, cc, "ma")
			} else {
				c.text(x+22, y-22, trunc(nd.Label, 34), fonts.Bold, 18, tc, "la")
				sub := trunc(nd.Sub, 40)
				if lit {
					sub = stats
				}
				c.text(x+22, y+2, sub, fonts.Mono, 16, cc, "la")
			}
		}
		c.text(1880, 40, s.Clock(f), fonts.MonoBold, 44, analysis.Cyan, "ra")
		c.text(1880, 104, fmt.Sprintf("sent to internet %s  ·  sent to Internal Network %s", analysis.HumanBytes(float64(netOut)), analysis.HumanBytes(float64(lanOut))), fonts.Mono, 16, scene.MUT, "ra")
		cp := s.Captions[s.FrameCap[f]]
		c.box(40, 800, 840, 860, 10, panel, cp.Color, 1)
		c.text(60, 830, trunc(cp.Text, 90), fonts.Regular, 16, scene.TXT, "lm")
		upto := (f + 1) * (scene.TLX1 - scene.TLX0) / s.Frames
		strip(c, s.StripInt, 975, analysis.Amber, upto, false)
		strip(c, s.StripLan, 1050, analysis.Green, upto, false)
		c.rect(float64(scene.TLX0+upto)-1, 890, float64(scene.TLX0+upto)+1, 1052, scene.TXT)
		if err := emit(c); err != nil {
			return err
		}
		if progress != nil && f%300 == 0 {
			fmt.Fprintf(progress, "frame %d/%d\n", f, s.Frames)
		}
	}
	for i := 0; i < fps*2; i++ {
		if err := emit(c); err != nil {
			return err
		}
	}
	if s.Cards {
		for i := 0; i < fps*7; i++ {
			card(c, s.Summary, math.Min(1, float64(i)/20))
			if err := emit(c); err != nil {
				return err
			}
		}
	}
	return nil
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func strip(c *canvas, h []int, y float64, col analysis.RGB, upto int, dim bool) {
	dc := blend(col, bg, 0.3)
	for i, v := range h {
		if v == 0 {
			continue
		}
		cc := col
		if dim || i > upto {
			if !dim {
				continue // already drawn dim in the base
			}
			cc = dc
		}
		x := float64(scene.TLX0 + i)
		c.rect(x, y-float64(v), x+1, y, cc)
	}
}

func drawBase(c *canvas, s *scene.Scene) {
	c.rect(0, 0, 1920, 1080, bg)
	c.rect(860, 150, 1910, 860, inet)
	for y := 150.0; y < 860; y += 14 {
		c.rect(859, y, 861, y+7, scene.BORDER)
	}
	c.text(40, 160, "INTERNAL NETWORK", fonts.Bold, 18, analysis.Green, "la")
	c.text(1890, 160, "INTERNET", fonts.Bold, 18, analysis.Amber, "ra")
	c.text(40, 36, s.Title, fonts.Bold, 40, scene.TXT, "la")
	c.text(42, 92, s.Subtitle, fonts.Regular, 20, scene.MUT, "la")
	for _, nd := range s.Nodes {
		c.line(scene.JX, scene.JY, float64(nd.X), float64(nd.Y), 2, rgba(nd.Color, 30.0/255))
	}
	c.box(scene.TLX0-20, 880, scene.TLX1+20, 1060, 12, panel, scene.BORDER, 1)
	c.text(110, 898, "log scale", fonts.Regular, 16, scene.DIM, "la")
	c.text(110, 950, "Internet", fonts.Bold, 18, analysis.Amber, "la")
	c.text(110, 1022, "Internal Network", fonts.Bold, 18, analysis.Green, "la")
	for _, b := range s.Bars {
		c.rect(float64(b.X0), 912, float64(b.X1), 916, b.Color)
	}
	for _, l := range s.Labels {
		c.text(float64(l.X), 918+float64(l.Row)*18, l.Text, fonts.Regular, 16, l.Color, "la")
	}
	for _, t := range s.Ticks {
		c.rect(float64(t), 1052, float64(t)+1, 1058, scene.DIM)
	}
	strip(c, s.StripInt, 975, analysis.Amber, -1, true)
	strip(c, s.StripLan, 1050, analysis.Green, -1, true)
}
