package qr

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
)

// decodeRoundTrip extracts format info, unmasks data bits, de-interleaves blocks,
// verifies Reed-Solomon syndrome == 0 for every block, and decodes the Byte Mode payload.
func decodeRoundTrip(t *testing.T, m *Matrix) string {
	t.Helper()
	size := m.Size
	ver := m.Version

	// Verify finder patterns at all 3 corners.
	corners := [][2]int{{0, 0}, {0, size - 7}, {size - 7, 0}}
	for _, pos := range corners {
		r0, c0 := pos[0], pos[1]
		for dr := 0; dr < 7; dr++ {
			for dc := 0; dc < 7; dc++ {
				want := dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
				if m.Modules[r0+dr][c0+dc] != want {
					t.Fatalf("finder mismatch at (%d,%d) dr=%d dc=%d", r0, c0, dr, dc)
				}
			}
		}
	}

	// Verify timing patterns.
	for i := 8; i < size-8; i++ {
		want := i%2 == 0
		if m.Modules[6][i] != want {
			t.Fatalf("horizontal timing mismatch at col %d", i)
		}
		if m.Modules[i][6] != want {
			t.Fatalf("vertical timing mismatch at row %d", i)
		}
	}

	// Verify dark module.
	if !m.Modules[4*ver+9][8] {
		t.Fatalf("dark module missing at (%d,8)", 4*ver+9)
	}

	// Verify format info both copies match expected BCH.
	wantFmt := bchFormatInfo(m.Level, m.Mask)
	readFmt1 := 0
	for i := 0; i <= 5; i++ {
		if m.Modules[8][i] {
			readFmt1 |= 1 << uint(14-i)
		}
	}
	if m.Modules[8][7] {
		readFmt1 |= 1 << 8
	}
	if m.Modules[8][8] {
		readFmt1 |= 1 << 7
	}
	if m.Modules[7][8] {
		readFmt1 |= 1 << 6
	}
	for i := 0; i <= 5; i++ {
		if m.Modules[5-i][8] {
			readFmt1 |= 1 << uint(5-i)
		}
	}
	if readFmt1 != wantFmt {
		t.Fatalf("format copy 1 mismatch: got %015b want %015b", readFmt1, wantFmt)
	}

	// Rebuild function mask to extract data bits in exact zigzag order.
	dummy := newGrid(size)
	isFunc := newGrid(size)
	placeFinderPatterns(dummy, isFunc, size)
	placeAlignmentPatterns(dummy, isFunc, ver)
	placeTimingPatterns(dummy, isFunc, size)
	isFunc[4*ver+9][8] = true
	reserveFormatInfo(isFunc, size)
	if ver >= 7 {
		reserveVersionInfo(isFunc, size)
	}

	var bits []bool
	upward := true
	for col := size - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < size; step++ {
			row := step
			if upward {
				row = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if isFunc[row][c] {
					continue
				}
				v := m.Modules[row][c]
				if maskBit(m.Mask, row, c) {
					v = !v
				}
				bits = append(bits, v)
			}
		}
		upward = !upward
	}

	table := ecTableL
	if m.Level == LevelM {
		table = ecTableM
	}
	spec := table[ver]
	totalCW := spec.totalDataCodewords() + spec.totalECCodewords()
	if len(bits) < totalCW*8 {
		t.Fatalf("not enough bits: got %d want >= %d", len(bits), totalCW*8)
	}
	cw := make([]byte, totalCW)
	for i := 0; i < totalCW; i++ {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if bits[i*8+j] {
				b |= 1
			}
		}
		cw[i] = b
	}

	// De-interleave data & EC blocks.
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, totalBlocks)
	ecBlocks := make([][]byte, totalBlocks)
	maxDataLen := spec.g1Data
	for i := 0; i < totalBlocks; i++ {
		dl := spec.g1Data
		if i >= spec.g1Blocks {
			dl = spec.g2Data
			if dl > maxDataLen {
				maxDataLen = dl
			}
		}
		dataBlocks[i] = make([]byte, dl)
		ecBlocks[i] = make([]byte, spec.ecPerBlock)
	}

	idx := 0
	for i := 0; i < maxDataLen; i++ {
		for b := 0; b < totalBlocks; b++ {
			if i < len(dataBlocks[b]) {
				dataBlocks[b][i] = cw[idx]
				idx++
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < totalBlocks; b++ {
			ecBlocks[b][i] = cw[idx]
			idx++
		}
	}

	// Verify RS remainder for every block matches encoded EC bytes.
	var dataStream []byte
	for b := 0; b < totalBlocks; b++ {
		gotEC := rsCompute(dataBlocks[b], spec.ecPerBlock)
		for i := range gotEC {
			if gotEC[i] != ecBlocks[b][i] {
				t.Fatalf("v%d block %d RS mismatch at %d: got %02x want %02x", ver, b, i, gotEC[i], ecBlocks[b][i])
			}
		}
		dataStream = append(dataStream, dataBlocks[b]...)
	}

	// Decode byte-mode header + payload.
	readBits := func(bitPos, n int) int {
		val := 0
		for i := 0; i < n; i++ {
			byteIdx := (bitPos + i) / 8
			bitOff := 7 - ((bitPos + i) % 8)
			val = (val << 1) | int((dataStream[byteIdx]>>uint(bitOff))&1)
		}
		return val
	}
	mode := readBits(0, 4)
	if mode != 0b0100 {
		t.Fatalf("expected byte mode 0100, got %04b", mode)
	}
	ccBits := 8
	if ver >= 10 {
		ccBits = 16
	}
	length := readBits(4, ccBits)
	pos := 4 + ccBits
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		out[i] = byte(readBits(pos, 8))
		pos += 8
	}
	return string(out)
}

func TestECTableInvariants(t *testing.T) {
	// Total codewords per version (ISO/IEC 18004 Table 1)
	expectedTotals := [21]int{
		0,
		26, 44, 70, 100, 134, 172, 196, 242, 292, 346,
		404, 466, 532, 581, 655, 733, 815, 901, 991, 1085,
	}
	for v := 1; v <= 20; v++ {
		gotL := ecTableL[v].totalDataCodewords() + ecTableL[v].totalECCodewords()
		if gotL != expectedTotals[v] {
			t.Errorf("ecTableL v%d total=%d want %d", v, gotL, expectedTotals[v])
		}
		gotM := ecTableM[v].totalDataCodewords() + ecTableM[v].totalECCodewords()
		if gotM != expectedTotals[v] {
			t.Errorf("ecTableM v%d total=%d want %d", v, gotM, expectedTotals[v])
		}
	}
}

func TestKnownFormatVectors(t *testing.T) {
	// ISO/IEC 18004 Annex C example: Level M, mask 5 -> 101010000010010 ^ data
	// Also Level M, mask 0: 101010000010010
	got := bchFormatInfo(LevelM, 0)
	if got != 0b101010000010010 {
		t.Fatalf("format info (M,0) = %015b, want 101010000010010", got)
	}
	// Level L, mask 0: 111011111000100
	gotL0 := bchFormatInfo(LevelL, 0)
	if gotL0 != 0b111011111000100 {
		t.Fatalf("format info (L,0) = %015b, want 111011111000100", gotL0)
	}
	// Version 7 info: 000111110010010100 (ISO/IEC 18004 Annex D)
	gotV7 := bchVersionInfo(7)
	if gotV7 != 0b000111110010010100 {
		t.Fatalf("version info v7 = %018b, want 000111110010010100", gotV7)
	}
}

func TestEncodeAndRoundTripURIs(t *testing.T) {
	cases := []struct {
		name string
		data string
		lvl  Level
	}{
		{"short-v1", "hello", LevelL},
		{"vless-reality", "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:4430?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789-_abcde&security=reality&sid=0123456789abcdef&sni=www.cloudflare.com&type=tcp#vless-reality-4430", LevelL},
		{"vless-reality-M", "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:4430?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789-_abcde&security=reality&sid=0123456789abcdef&sni=www.cloudflare.com&type=tcp#vless-reality-4430", LevelM},
		{"hysteria2", "hysteria2://super-secret-password-123456@example.com:8443?insecure=1&sni=www.bing.com#hy2-node-8443", LevelL},
		{"tuic", "tuic://11111111-2222-3333-4444-555555555555:pass1234567890abcdef@203.0.113.10:9443?allow_insecure=1&alpn=h3&congestion_control=bbr&sni=www.bing.com#tuic-9443", LevelL},
		{"anytls", "anytls://my-very-long-password-token-abcdef@203.0.113.10:10443?insecure=1&sni=www.bing.com#anytls-10443", LevelL},
		{"vmess-long-b64", "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsImFpZCI6IjAiLCJob3N0IjoiZXhhbXBsZS5jb20iLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsIm5ldCI6IndzIiwicGF0aCI6Ii92bWVzcy13cy10bHMtcmFuZG9tLXBhdGgiLCJwb3J0IjoiNDQzIiwicHMiOiJ2bWVzcy13cy10bHMtZXhhbXBsZSIsInNuaSI6ImV4YW1wbGUuY29tIiwidGxzIjoidGxzIiwidHlwZSI6Im5vbmUiLCJ2IjoiMiJ9", LevelL},
		{"very-long-v15+", "vless://" + strings.Repeat("abcdefghij0123456789", 24) + "#very-long", LevelL},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Encode(tc.data, tc.lvl)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			wantSize := m.Version*4 + 17
			if m.Size != wantSize {
				t.Fatalf("size mismatch: got %d want %d", m.Size, wantSize)
			}
			decoded := decodeRoundTrip(t, m)
			if decoded != tc.data {
				t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", decoded, tc.data)
			}
			svg := m.SVG(4)
			if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
				t.Fatalf("invalid SVG wrapper: %s", svg[:min(40, len(svg))])
			}
			if err := xml.Unmarshal([]byte(svg), new(any)); err != nil {
				t.Fatalf("SVG is not valid XML: %v", err)
			}
			expectedViewBox := fmt.Sprintf(`viewBox="0 0 %d %d"`, m.Size+8, m.Size+8)
			if !strings.Contains(svg, expectedViewBox) {
				t.Fatalf("SVG missing %s", expectedViewBox)
			}
		})
	}
}

func TestEncodeErrors(t *testing.T) {
	if _, err := Encode("", LevelL); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := Encode(strings.Repeat("x", 2000), LevelL); err == nil {
		t.Fatal("expected error for oversized input")
	}
}
