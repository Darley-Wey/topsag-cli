package captcha

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestEmbeddedDigitsThroughImagePipeline(t *testing.T) {
	tmpl, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, digits := range []string{"0123", "4567", "8901"} {
		img := image.NewGray(image.Rect(0, 0, 4*52, 72))
		for i := range img.Pix {
			img.Pix[i] = 255
		}
		for n, d := range digits {
			off := int(d-'0') * 8 * 24 * 32
			for y := 0; y < 32; y++ {
				for x := 0; x < 24; x++ {
					if tmpl[off+y*24+x] != 0 {
						for dy := 0; dy < 2; dy++ {
							for dx := 0; dx < 2; dx++ {
								img.SetGray(n*52+x*2+2+dx, y*2+4+dy, color.Gray{0})
							}
						}
					}
				}
			}
		}
		var b bytes.Buffer
		png.Encode(&b, img)
		got, err := Recognize(b.Bytes())
		if err != nil || got != digits {
			t.Errorf("%s => %s (%v)", digits, got, err)
		}
	}
	if _, err := Recognize([]byte("not an image")); err == nil {
		t.Fatal("invalid image accepted")
	}
}
