// Package fonts provides the embedded Go fonts used for measuring and drawing text.
package fonts

import (
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/gomonobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
)

// Style selects a typeface.
type Style int

const (
	Regular Style = iota
	Bold
	Mono
	MonoBold
)

var (
	mu    sync.Mutex
	fonts = map[Style]*opentype.Font{}
	faces = map[[2]int]font.Face{}
	data  = map[Style][]byte{Regular: goregular.TTF, Bold: gobold.TTF, Mono: gomono.TTF, MonoBold: gomonobold.TTF}
)

// Face returns a face of the given style and pixel size.
func Face(s Style, size float64) font.Face {
	mu.Lock()
	defer mu.Unlock()
	k := [2]int{int(s), int(size * 4)}
	if f, ok := faces[k]; ok {
		return f
	}
	f, ok := fonts[s]
	if !ok {
		var err error
		f, err = opentype.Parse(data[s])
		if err != nil {
			panic(err)
		}
		fonts[s] = f
	}
	face, err := opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingNone})
	if err != nil {
		panic(err)
	}
	faces[k] = face
	return face
}

// Width measures s in pixels.
func Width(s Style, size float64, text string) float64 {
	return float64(font.MeasureString(Face(s, size), text)) / 64
}
