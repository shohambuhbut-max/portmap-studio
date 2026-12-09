//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
)

func main() {
	const size = 256
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	bg := color.NRGBA{0x16, 0x18, 0x1D, 0xFF}
	border := color.NRGBA{0xE0, 0x52, 0x19, 0xFF}
	slotBg := color.NRGBA{0x0C, 0x0E, 0x12, 0xFF}
	emerald := color.NRGBA{0x10, 0xB9, 0x81, 0xFF}
	amber := color.NRGBA{0xF5, 0x9E, 0x0B, 0xFF}
	cobalt := color.NRGBA{0x3B, 0x82, 0xF6, 0xFF}
	rail := color.NRGBA{0x5A, 0x62, 0x73, 0xFF}

	// Rounded switch chassis rectangle
	fillRoundedRect(img, 14, 40, 242, 216, 28, border)
	fillRoundedRect(img, 24, 50, 232, 206, 20, bg)

	// Three Ethernet port blocks with glowing status LEDs
	leds := []color.NRGBA{emerald, amber, cobalt}
	for i := 0; i < 3; i++ {
		x0 := 44 + i*60
		// LED strip above port
		fillRect(img, x0+6, 78, x0+42, 94, leds[i])
		// RJ45 port socket
		fillRect(img, x0, 102, x0+48, 146, slotBg)
		// Subtle copper pins inside bottom of jack
		for p := 0; p < 5; p++ {
			px := x0 + 8 + p*7
			fillRect(img, px, 134, px+3, 142, amber)
		}
	}

	// Bottom brushed hardware rule + accent mark
	fillRect(img, 44, 172, 166, 184, rail)
	fillRect(img, 178, 172, 212, 184, border)

	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		panic(err)
	}
	pngBytes := pngBuf.Bytes()

	// Write standard PNG-compressed 256x256 Windows .ico file
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1)) // type: icon
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1)) // count: 1

	ico.WriteByte(0)                                                     // width: 0 means 256
	ico.WriteByte(0)                                                     // height: 0 means 256
	ico.WriteByte(0)                                                     // color count
	ico.WriteByte(0)                                                     // reserved
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))               // planes
	_ = binary.Write(&ico, binary.LittleEndian, uint16(32))              // bpp
	_ = binary.Write(&ico, binary.LittleEndian, uint32(len(pngBytes)))   // image size
	_ = binary.Write(&ico, binary.LittleEndian, uint32(6+16))            // offset
	ico.Write(pngBytes)

	_ = os.MkdirAll("assets", 0755)
	outPath := filepath.Join("assets", "app.ico")
	if err := os.WriteFile(outPath, ico.Bytes(), 0644); err != nil {
		panic(err)
	}
}

func fillRect(img *image.NRGBA, x0, y0, x1, y1 int, c color.NRGBA) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			img.SetNRGBA(x, y, c)
		}
	}
}

func fillRoundedRect(img *image.NRGBA, x0, y0, x1, y1, r int, c color.NRGBA) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			dx, dy := 0, 0
			if x < x0+r {
				dx = (x0 + r) - x
			} else if x >= x1-r {
				dx = x - (x1 - r - 1)
			}
			if y < y0+r {
				dy = (y0 + r) - y
			} else if y >= y1-r {
				dy = y - (y1 - r - 1)
			}
			if dx*dx+dy*dy <= r*r {
				img.SetNRGBA(x, y, c)
			}
		}
	}
}
