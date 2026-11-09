// Package captcha implements the existing offline four-digit template recognizer.
package captcha

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"errors"
	"image"
	_ "image/png"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
)

//go:embed templates.zlib
var compressed []byte
var templates []byte
var templateErr error
var once sync.Once

func load() ([]byte, error) {
	once.Do(func() {
		r, err := zlib.NewReader(bytes.NewReader(compressed))
		if err != nil {
			templateErr = err
			return
		}
		defer r.Close()
		templates, templateErr = io.ReadAll(io.LimitReader(r, 10*8*24*32+1))
		if len(templates) != 10*8*24*32 {
			templateErr = errors.New("invalid embedded captcha templates")
		}
	})
	return templates, templateErr
}

func Recognize(data []byte) (string, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
		return "", errors.New("invalid captcha image")
	}
	im, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	w, h := cfg.Width, cfg.Height
	gray := make([]byte, w*h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r, g, b, _ := im.At(x+im.Bounds().Min.X, y+im.Bounds().Min.Y).RGBA()
			gray[y*w+x] = byte(((r>>8)*299 + (g>>8)*587 + (b>>8)*114 + 500) / 1000)
		}
	}
	// Match Pillow's MaxFilter(3), MinFilter(3), then the original threshold.
	gray = filter(filter(gray, w, h, true), w, h, false)
	mask := make([]bool, len(gray))
	for i, v := range gray {
		mask[i] = v < 225
	}
	boxes := components(mask, w, h)
	sort.Slice(boxes, func(i, j int) bool { return boxes[i].Min.X < boxes[j].Min.X })
	var merged []image.Rectangle
	for _, box := range boxes {
		found := false
		for i, cur := range merged {
			if max(box.Min.X, cur.Min.X)-min(box.Max.X, cur.Max.X) <= 2 {
				merged[i] = cur.Union(box)
				found = true
				break
			}
		}
		if !found {
			merged = append(merged, box)
		}
	}
	var split []image.Rectangle
	for _, box := range merged {
		if box.Dx() <= 58 {
			split = append(split, box)
			continue
		}
		// The original splitter locates the column containing the least background.
		start, end := box.Dx()/4, box.Dx()*3/4
		at, best := start, h+1
		for x := start; x < end; x++ {
			count := 0
			for y := box.Min.Y; y < box.Max.Y; y++ {
				if !mask[y*w+box.Min.X+x] {
					count++
				}
			}
			if count < best {
				at, best = x, count
			}
		}
		x := box.Min.X + at
		split = append(split, image.Rect(box.Min.X, box.Min.Y, x, box.Max.Y), image.Rect(x, box.Min.Y, box.Max.X, box.Max.Y))
	}
	if len(split) != 4 {
		return "", errors.New("captcha does not contain four recognizable digits")
	}
	sort.Slice(split, func(i, j int) bool { return split[i].Min.X < split[j].Min.X })
	tmpl, err := load()
	if err != nil {
		return "", err
	}
	var result strings.Builder
	for _, box := range split {
		box = tightBounds(mask, w, box)
		if box.Empty() {
			return "", errors.New("empty captcha digit")
		}
		glyph := make([]byte, 24*32)
		scale := min(20.0/float64(box.Dx()), 28.0/float64(box.Dy()))
		rw, rh := max(1, int(math.RoundToEven(float64(box.Dx())*scale))), max(1, int(math.RoundToEven(float64(box.Dy())*scale)))
		for y := 0; y < rh; y++ {
			for x := 0; x < rw; x++ {
				sx := min(box.Dx()-1, int((float64(x)+0.5)*float64(box.Dx())/float64(rw))) + box.Min.X
				sy := min(box.Dy()-1, int((float64(y)+0.5)*float64(box.Dy())/float64(rh))) + box.Min.Y
				if mask[sy*w+sx] {
					glyph[(y+(32-rh)/2)*24+x+(24-rw)/2] = 1
				}
			}
		}
		best, second, digit := len(glyph)+1, len(glyph)+1, 0
		for d := 0; d < 10; d++ {
			distance := len(glyph) + 1
			for variant := 0; variant < 8; variant++ {
				n := 0
				off := (d*8 + variant) * len(glyph)
				for j, b := range glyph {
					if b != tmpl[off+j] {
						n++
					}
				}
				distance = min(distance, n)
			}
			if distance < best {
				second, best, digit = best, distance, d
			} else if distance < second {
				second = distance
			}
		}
		if best > 144 || best == second {
			return "", errors.New("captcha digit did not match templates confidently")
		}
		result.WriteByte(byte('0' + digit))
	}
	return result.String(), nil
}

func filter(src []byte, w, h int, maximum bool) []byte {
	dst := make([]byte, len(src))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := byte(255)
			if maximum {
				v = 0
			}
			for dy := -1; dy <= 1; dy++ {
				for dx := -1; dx <= 1; dx++ {
					p := src[max(0, min(h-1, y+dy))*w+max(0, min(w-1, x+dx))]
					if maximum {
						v = max(v, p)
					} else {
						v = min(v, p)
					}
				}
			}
			dst[y*w+x] = v
		}
	}
	return dst
}

func components(mask []bool, w, h int) []image.Rectangle {
	seen := make([]bool, len(mask))
	var boxes []image.Rectangle
	for start, on := range mask {
		if !on || seen[start] {
			continue
		}
		seen[start] = true
		stack := []int{start}
		box := image.Rect(start%w, start/w, start%w+1, start/w+1)
		size := 0
		for len(stack) > 0 {
			p := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			x, y := p%w, p/w
			size++
			box = box.Union(image.Rect(x, y, x+1, y+1))
			for ny := max(0, y-1); ny < min(h, y+2); ny++ {
				for nx := max(0, x-1); nx < min(w, x+2); nx++ {
					i := ny*w + nx
					if mask[i] && !seen[i] {
						seen[i] = true
						stack = append(stack, i)
					}
				}
			}
		}
		if size >= 150 && box.Dy() >= 30 && box.Dx() >= 8 {
			boxes = append(boxes, box)
		}
	}
	return boxes
}

func tightBounds(mask []bool, w int, box image.Rectangle) image.Rectangle {
	var result image.Rectangle
	for y := box.Min.Y; y < box.Max.Y; y++ {
		for x := box.Min.X; x < box.Max.X; x++ {
			if mask[y*w+x] {
				result = result.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}
	return result
}
