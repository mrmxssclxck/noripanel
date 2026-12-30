package sub

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"

	"github.com/boombuler/barcode/qr"
)

const (
	// QR codes need a 4-module quiet zone to be reliably detected by mobile scanners.
	qrQuietZone = 4
	qrTargetPx  = 720
	qrMaxScale  = 16
	qrMinScale  = 4
)

// QRDataURL renders content as a QR code PNG data URL with a 4-module quiet zone
// and crisp integer module scaling. Dense payloads (AmneziaWG configs, subscription
// JSON) use lower error correction to keep the module count and scan complexity down.
func QRDataURL(content string) (string, error) {
	level := qr.M
	if len(content) > 300 {
		level = qr.L
	}
	code, err := qr.Encode(content, level, qr.Auto)
	if err != nil {
		return "", err
	}
	b := code.Bounds()
	modules := b.Dx()
	if b.Dy() > modules {
		modules = b.Dy()
	}
	side := modules + 2*qrQuietZone
	scale := qrTargetPx / side
	if scale > qrMaxScale {
		scale = qrMaxScale
	}
	if scale < qrMinScale {
		scale = qrMinScale
	}
	size := side * scale
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	white := color.RGBA{R: 255, G: 255, B: 255, A: 255}
	black := color.RGBA{A: 255}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.SetRGBA(x, y, white)
		}
	}
	for my := 0; my < b.Dy(); my++ {
		for mx := 0; mx < b.Dx(); mx++ {
			r, g, bl, _ := code.At(b.Min.X+mx, b.Min.Y+my).RGBA()
			if r != 0 || g != 0 || bl != 0 {
				continue
			}
			x0 := (mx + qrQuietZone) * scale
			y0 := (my + qrQuietZone) * scale
			for y := y0; y < y0+scale; y++ {
				for x := x0; x < x0+scale; x++ {
					img.SetRGBA(x, y, black)
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
