package mp4out

import (
	"image"
	"image/color"
	"math"

	"github.com/apjone/pcap-replay/internal/analysis"
	"github.com/apjone/pcap-replay/internal/fonts"
	"golang.org/x/image/font"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// canvas draws in 1920x1080 logical coordinates onto an image of any size.
type canvas struct {
	img *image.RGBA
	s   float64
	z   *vector.Rasterizer
}

func newCanvas(w, h int) *canvas {
	return &canvas{img: image.NewRGBA(image.Rect(0, 0, w, h)), s: float64(w) / 1920, z: vector.NewRasterizer(1, 1)}
}

func rgba(c analysis.RGB, a float64) color.NRGBA {
	return color.NRGBA{c[0], c[1], c[2], uint8(math.Max(0, math.Min(255, a*255)))}
}

func blend(c, bg analysis.RGB, a float64) analysis.RGB {
	var o analysis.RGB
	for i := range c {
		o[i] = uint8(float64(bg[i]) + (float64(c[i])-float64(bg[i]))*a)
	}
	return o
}

// path builds a shape in device coordinates and fills it.
func (c *canvas) fill(bx0, by0, bx1, by1 float64, col color.NRGBA, build func(z *vector.Rasterizer, ox, oy float64)) {
	b := c.img.Bounds()
	x0, y0 := int(math.Floor(bx0)), int(math.Floor(by0))
	x1, y1 := int(math.Ceil(bx1)), int(math.Ceil(by1))
	if x1 <= b.Min.X || y1 <= b.Min.Y || x0 >= b.Max.X || y0 >= b.Max.Y || x1 <= x0 || y1 <= y0 {
		return
	}
	c.z.Reset(x1-x0, y1-y0)
	build(c.z, float64(x0), float64(y0))
	c.z.Draw(c.img, image.Rect(x0, y0, x1, y1), image.NewUniform(col), image.Point{})
}

func (c *canvas) circle(cx, cy, r float64, col color.NRGBA) {
	cx, cy, r = cx*c.s, cy*c.s, r*c.s
	if r <= 0 {
		return
	}
	c.fill(cx-r-1, cy-r-1, cx+r+1, cy+r+1, col, func(z *vector.Rasterizer, ox, oy float64) {
		k := 0.5523 * r
		x, y := float32(cx-ox), float32(cy-oy)
		R, K := float32(r), float32(k)
		z.MoveTo(x+R, y)
		z.CubeTo(x+R, y+K, x+K, y+R, x, y+R)
		z.CubeTo(x-K, y+R, x-R, y+K, x-R, y)
		z.CubeTo(x-R, y-K, x-K, y-R, x, y-R)
		z.CubeTo(x+K, y-R, x+R, y-K, x+R, y)
		z.ClosePath()
	})
}

func (c *canvas) line(x0, y0, x1, y1, w float64, col color.NRGBA) {
	x0, y0, x1, y1, w = x0*c.s, y0*c.s, x1*c.s, y1*c.s, math.Max(1, w*c.s)
	dx, dy := x1-x0, y1-y0
	L := math.Hypot(dx, dy)
	if L == 0 {
		return
	}
	nx, ny := -dy/L*w/2, dx/L*w/2
	c.fill(math.Min(x0, x1)-w, math.Min(y0, y1)-w, math.Max(x0, x1)+w, math.Max(y0, y1)+w, col, func(z *vector.Rasterizer, ox, oy float64) {
		z.MoveTo(float32(x0+nx-ox), float32(y0+ny-oy))
		z.LineTo(float32(x1+nx-ox), float32(y1+ny-oy))
		z.LineTo(float32(x1-nx-ox), float32(y1-ny-oy))
		z.LineTo(float32(x0-nx-ox), float32(y0-ny-oy))
		z.ClosePath()
	})
}

func (c *canvas) rrect(x0, y0, x1, y1, r float64, col color.NRGBA) {
	x0, y0, x1, y1, r = x0*c.s, y0*c.s, x1*c.s, y1*c.s, r*c.s
	c.fill(x0, y0, x1, y1, col, func(z *vector.Rasterizer, ox, oy float64) {
		a, b, cc, d := float32(x0-ox), float32(y0-oy), float32(x1-ox), float32(y1-oy)
		R := float32(r)
		z.MoveTo(a+R, b)
		z.LineTo(cc-R, b)
		z.QuadTo(cc, b, cc, b+R)
		z.LineTo(cc, d-R)
		z.QuadTo(cc, d, cc-R, d)
		z.LineTo(a+R, d)
		z.QuadTo(a, d, a, d-R)
		z.LineTo(a, b+R)
		z.QuadTo(a, b, a+R, b)
		z.ClosePath()
	})
}

// box draws a rounded rectangle with an outline.
func (c *canvas) box(x0, y0, x1, y1, r float64, fill, stroke analysis.RGB, sw float64) {
	c.rrect(x0, y0, x1, y1, r, rgba(stroke, 1))
	c.rrect(x0+sw, y0+sw, x1-sw, y1-sw, math.Max(0, r-sw), rgba(fill, 1))
}

// rect fills an axis-aligned rectangle without anti-aliasing (fast).
func (c *canvas) rect(x0, y0, x1, y1 float64, col analysis.RGB) {
	r := image.Rect(int(x0*c.s), int(y0*c.s), int(math.Ceil(x1*c.s)), int(math.Ceil(y1*c.s))).Intersect(c.img.Bounds())
	for y := r.Min.Y; y < r.Max.Y; y++ {
		i := c.img.PixOffset(r.Min.X, y)
		for x := r.Min.X; x < r.Max.X; x++ {
			c.img.Pix[i], c.img.Pix[i+1], c.img.Pix[i+2], c.img.Pix[i+3] = col[0], col[1], col[2], 255
			i += 4
		}
	}
}

// text draws s. anchor is two letters like Pillow: l/m/r then a (top) or m (middle).
func (c *canvas) text(x, y float64, s string, st fonts.Style, size float64, col analysis.RGB, anchor string) float64 {
	face := fonts.Face(st, size*c.s)
	w := float64(font.MeasureString(face, s)) / 64
	m := face.Metrics()
	asc, desc := float64(m.Ascent)/64, float64(m.Descent)/64
	px, py := x*c.s, y*c.s
	switch anchor[0] {
	case 'm':
		px -= w / 2
	case 'r':
		px -= w
	}
	if anchor[1] == 'm' {
		py += (asc - desc) / 2
	} else {
		py += asc
	}
	d := font.Drawer{Dst: c.img, Src: image.NewUniform(rgba(col, 1)), Face: face,
		Dot: fixed.Point26_6{X: fixed.Int26_6(px * 64), Y: fixed.Int26_6(py * 64)}}
	d.DrawString(s)
	return w / c.s
}
