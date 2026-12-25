package qr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Level represents QR error correction level.
type Level int

const (
	LevelL Level = iota // ~7% recovery
	LevelM              // ~15% recovery
)

// ParseLevel parses "L" or "M" (case-insensitive), defaulting to LevelL.
func ParseLevel(s string) Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "M":
		return LevelM
	default:
		return LevelL
	}
}

// Matrix holds the encoded QR symbol modules.
type Matrix struct {
	Version int
	Level   Level
	Mask    int
	Size    int
	Modules [][]bool // [row][col], true = dark module
}

// Encode encodes data in QR Byte Mode using the smallest version (1..20)
// that fits at the requested error correction level.
func Encode(data string, level Level) (*Matrix, error) {
	payload := []byte(data)
	if len(payload) == 0 {
		return nil, errors.New("qr: empty input")
	}

	ver, blockInfo, err := selectVersion(len(payload), level)
	if err != nil {
		return nil, err
	}

	dataCW := buildDataCodewords(payload, ver, blockInfo)
	finalBits := interleaveAndECC(dataCW, ver, blockInfo)

	size := ver*4 + 17
	base := newGrid(size)
	isFunc := newGrid(size)

	placeFinderPatterns(base, isFunc, size)
	placeAlignmentPatterns(base, isFunc, ver)
	placeTimingPatterns(base, isFunc, size)
	// Dark module at (4*version + 9, 8)
	base[4*ver+9][8] = true
	isFunc[4*ver+9][8] = true
	reserveFormatInfo(isFunc, size)
	if ver >= 7 {
		reserveVersionInfo(isFunc, size)
	}

	placeDataBits(base, isFunc, size, finalBits)

	bestMask := 0
	bestPenalty := 1 << 30
	var bestGrid [][]bool

	for mask := 0; mask < 8; mask++ {
		cand := cloneGrid(base)
		applyMask(cand, isFunc, size, mask)
		writeFormatInfo(cand, size, level, mask)
		if ver >= 7 {
			writeVersionInfo(cand, size, ver)
		}
		p := computePenalty(cand, size)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = cand
		}
	}

	return &Matrix{
		Version: ver,
		Level:   level,
		Mask:    bestMask,
		Size:    size,
		Modules: bestGrid,
	}, nil
}

// SVG renders the QR matrix as a crisp standalone SVG document with white background
// and quiet zone (default 4 modules when border <= 0).
func (m *Matrix) SVG(border int) string {
	if border < 0 {
		border = 4
	}
	if border == 0 {
		border = 4
	}
	total := m.Size + border*2
	var b strings.Builder
	b.Grow(total * total)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="100%%" height="100%%" shape-rendering="crispEdges">`, total, total)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, total, total)
	b.WriteString(`<path fill="#000000" d="`)
	for r := 0; r < m.Size; r++ {
		y := r + border
		row := m.Modules[r]
		c := 0
		for c < m.Size {
			if !row[c] {
				c++
				continue
			}
			start := c
			for c < m.Size && row[c] {
				c++
			}
			runLen := c - start
			b.WriteByte('M')
			b.WriteString(strconv.Itoa(start + border))
			b.WriteByte(',')
			b.WriteString(strconv.Itoa(y))
			b.WriteByte('h')
			b.WriteString(strconv.Itoa(runLen))
			b.WriteString("v1h-")
			b.WriteString(strconv.Itoa(runLen))
			b.WriteByte('z')
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// EncodeSVG is a convenience helper returning SVG markup directly.
func EncodeSVG(data string, level Level, border int) (string, error) {
	m, err := Encode(data, level)
	if err != nil {
		return "", err
	}
	return m.SVG(border), nil
}

// --- Version & EC block tables (ISO/IEC 18004, Versions 1..20, Levels L and M) ---

type ecBlockSpec struct {
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
}

func (s ecBlockSpec) totalDataCodewords() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

func (s ecBlockSpec) totalECCodewords() int {
	return (s.g1Blocks + s.g2Blocks) * s.ecPerBlock
}

// Indexed by version (1..20); index 0 unused.
var ecTableL = [21]ecBlockSpec{
	{},
	{7, 1, 19, 0, 0},     // v1:  26 total (19 data, 7 ec)
	{10, 1, 34, 0, 0},    // v2:  44
	{15, 1, 55, 0, 0},    // v3:  70
	{20, 1, 80, 0, 0},    // v4:  100
	{26, 1, 108, 0, 0},   // v5:  134
	{18, 2, 68, 0, 0},    // v6:  172
	{20, 2, 78, 0, 0},    // v7:  196
	{24, 2, 97, 0, 0},    // v8:  242
	{30, 2, 116, 0, 0},   // v9:  292
	{18, 2, 68, 2, 69},   // v10: 346
	{20, 4, 81, 0, 0},    // v11: 404
	{24, 2, 92, 2, 93},   // v12: 466
	{26, 4, 107, 0, 0},   // v13: 532
	{30, 3, 115, 1, 116}, // v14: 581
	{22, 5, 87, 1, 88},   // v15: 655
	{24, 5, 98, 1, 99},   // v16: 733
	{28, 1, 107, 5, 108}, // v17: 815
	{30, 5, 120, 1, 121}, // v18: 901
	{28, 3, 113, 4, 114}, // v19: 991
	{28, 3, 107, 5, 108}, // v20: 1085
}

var ecTableM = [21]ecBlockSpec{
	{},
	{10, 1, 16, 0, 0},    // v1:  26
	{16, 1, 28, 0, 0},    // v2:  44
	{26, 1, 44, 0, 0},    // v3:  70
	{18, 2, 32, 0, 0},    // v4:  100
	{24, 2, 43, 0, 0},    // v5:  134
	{16, 4, 27, 0, 0},    // v6:  172
	{18, 4, 31, 0, 0},    // v7:  196
	{22, 2, 38, 2, 39},   // v8:  242
	{22, 3, 36, 2, 37},   // v9:  292
	{26, 4, 43, 1, 44},   // v10: 346
	{30, 1, 50, 4, 51},   // v11: 404
	{22, 6, 36, 2, 37},   // v12: 466
	{22, 8, 37, 1, 38},   // v13: 532
	{24, 4, 40, 5, 41},   // v14: 581
	{24, 5, 41, 5, 42},   // v15: 655
	{28, 7, 45, 3, 46},   // v16: 733
	{28, 10, 46, 1, 47},  // v17: 815
	{26, 9, 43, 4, 44},   // v18: 901
	{26, 3, 44, 11, 45},  // v19: 991
	{26, 3, 41, 13, 42},  // v20: 1085
}

// Alignment pattern center coordinates (ISO/IEC 18004 Annex E), versions 1..20.
var alignmentCoords = [21][]int{
	nil,
	nil,             // v1
	{6, 18},         // v2
	{6, 22},         // v3
	{6, 26},         // v4
	{6, 30},         // v5
	{6, 34},         // v6
	{6, 22, 38},     // v7
	{6, 24, 42},     // v8
	{6, 26, 46},     // v9
	{6, 28, 50},     // v10
	{6, 30, 54},     // v11
	{6, 32, 58},     // v12
	{6, 34, 62},     // v13
	{6, 26, 46, 66}, // v14
	{6, 26, 48, 70}, // v15
	{6, 26, 50, 74}, // v16
	{6, 30, 54, 78}, // v17
	{6, 30, 56, 82}, // v18
	{6, 30, 58, 86}, // v19
	{6, 34, 62, 90}, // v20
}

var remainderBits = [21]int{
	0,
	0, 7, 7, 7, 7, 7, 0, 0, 0, 0,
	0, 0, 0, 3, 3, 3, 3, 3, 3, 3,
}

func selectVersion(dataLen int, level Level) (int, ecBlockSpec, error) {
	table := ecTableL
	if level == LevelM {
		table = ecTableM
	}
	for v := 1; v <= 20; v++ {
		charCountBits := 8
		if v >= 10 {
			charCountBits = 16
		}
		totalBits := table[v].totalDataCodewords() * 8
		needed := 4 + charCountBits + dataLen*8
		if needed <= totalBits {
			return v, table[v], nil
		}
	}
	return 0, ecBlockSpec{}, fmt.Errorf("qr: payload too large (%d bytes) for version 1-20", dataLen)
}

// --- Bit buffer & data codeword encoding ---

type bitBuf struct {
	bits []bool
}

func (bb *bitBuf) write(val int, n int) {
	for i := n - 1; i >= 0; i-- {
		bb.bits = append(bb.bits, (val>>uint(i))&1 == 1)
	}
}

func buildDataCodewords(payload []byte, version int, spec ecBlockSpec) []byte {
	var bb bitBuf
	// Byte mode indicator: 0100
	bb.write(0b0100, 4)
	// Character count indicator: 8 bits (v1-9), 16 bits (v10-20)
	if version >= 10 {
		bb.write(len(payload), 16)
	} else {
		bb.write(len(payload), 8)
	}
	for _, b := range payload {
		bb.write(int(b), 8)
	}

	totalBits := spec.totalDataCodewords() * 8
	// Terminator: up to 4 zero bits
	term := totalBits - len(bb.bits)
	if term > 4 {
		term = 4
	}
	for i := 0; i < term; i++ {
		bb.bits = append(bb.bits, false)
	}
	// Pad to byte boundary
	for len(bb.bits)%8 != 0 {
		bb.bits = append(bb.bits, false)
	}
	// Convert to bytes
	cw := make([]byte, 0, spec.totalDataCodewords())
	for i := 0; i < len(bb.bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if bb.bits[i+j] {
				b |= 1
			}
		}
		cw = append(cw, b)
	}
	// Pad codewords alternating 0xEC, 0x11
	pads := [2]byte{0xEC, 0x11}
	for i := 0; len(cw) < spec.totalDataCodewords(); i++ {
		cw = append(cw, pads[i%2])
	}
	return cw
}

// --- GF(256) & Reed-Solomon ---

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGenerator(degree int) []byte {
	g := []byte{1}
	for i := 0; i < degree; i++ {
		root := gfExp[i]
		next := make([]byte, len(g)+1)
		for j, coef := range g {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		g = next
	}
	return g
}

func rsCompute(data []byte, ecLen int) []byte {
	gen := rsGenerator(ecLen)
	rem := make([]byte, len(data)+ecLen)
	copy(rem, data)
	for i := 0; i < len(data); i++ {
		factor := rem[i]
		if factor == 0 {
			continue
		}
		for j := 0; j < len(gen); j++ {
			rem[i+j] ^= gfMul(gen[j], factor)
		}
	}
	return rem[len(data):]
}

func interleaveAndECC(dataCW []byte, version int, spec ecBlockSpec) []bool {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, totalBlocks)
	ecBlocks := make([][]byte, 0, totalBlocks)

	offset := 0
	maxDataLen := spec.g1Data
	for i := 0; i < spec.g1Blocks; i++ {
		blk := dataCW[offset : offset+spec.g1Data]
		offset += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsCompute(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := dataCW[offset : offset+spec.g2Data]
		offset += spec.g2Data
		if spec.g2Data > maxDataLen {
			maxDataLen = spec.g2Data
		}
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsCompute(blk, spec.ecPerBlock))
	}

	var out bitBuf
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out.write(int(blk[i]), 8)
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			out.write(int(blk[i]), 8)
		}
	}
	for i := 0; i < remainderBits[version]; i++ {
		out.bits = append(out.bits, false)
	}
	return out.bits
}

// --- Matrix construction ---

func newGrid(size int) [][]bool {
	g := make([][]bool, size)
	for i := range g {
		g[i] = make([]bool, size)
	}
	return g
}

func cloneGrid(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = make([]bool, len(src[i]))
		copy(dst[i], src[i])
	}
	return dst
}

func placeFinderPatterns(grid, isFunc [][]bool, size int) {
	positions := [3][2]int{
		{0, 0},
		{0, size - 7},
		{size - 7, 0},
	}
	for _, pos := range positions {
		r0, c0 := pos[0], pos[1]
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= size || c < 0 || c >= size {
					continue
				}
				isFunc[r][c] = true
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					onOuter := dr == 0 || dr == 6 || dc == 0 || dc == 6
					inCenter := dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4
					dark = onOuter || inCenter
				}
				grid[r][c] = dark
			}
		}
	}
}

func placeAlignmentPatterns(grid, isFunc [][]bool, version int) {
	coords := alignmentCoords[version]
	if len(coords) == 0 {
		return
	}
	for _, r := range coords {
		for _, c := range coords {
			if isFunc[r][c] {
				continue // skip overlap with finder patterns
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					rr, cc := r+dr, c+dc
					isFunc[rr][cc] = true
					dark := abs(dr) == 2 || abs(dc) == 2 || (dr == 0 && dc == 0)
					grid[rr][cc] = dark
				}
			}
		}
	}
}

func placeTimingPatterns(grid, isFunc [][]bool, size int) {
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		if !isFunc[6][i] {
			grid[6][i] = dark
			isFunc[6][i] = true
		}
		if !isFunc[i][6] {
			grid[i][6] = dark
			isFunc[i][6] = true
		}
	}
}

func reserveFormatInfo(isFunc [][]bool, size int) {
	for i := 0; i <= 8; i++ {
		if i != 6 {
			isFunc[8][i] = true
			isFunc[i][8] = true
		}
	}
	for i := 0; i < 8; i++ {
		isFunc[8][size-1-i] = true
		if i < 7 {
			isFunc[size-1-i][8] = true
		}
	}
}

func reserveVersionInfo(isFunc [][]bool, size int) {
	for i := 0; i < 6; i++ {
		for j := 0; j < 3; j++ {
			isFunc[i][size-11+j] = true
			isFunc[size-11+j][i] = true
		}
	}
}

func placeDataBits(grid, isFunc [][]bool, size int, bits []bool) {
	idx := 0
	upward := true
	for col := size - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5 // skip vertical timing pattern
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
				if idx < len(bits) {
					grid[row][c] = bits[idx]
					idx++
				}
			}
		}
		upward = !upward
	}
}

func maskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	case 7:
		return ((r+c)%2+(r*c)%3)%2 == 0
	default:
		return false
	}
}

func applyMask(grid, isFunc [][]bool, size, mask int) {
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if !isFunc[r][c] && maskBit(mask, r, c) {
				grid[r][c] = !grid[r][c]
			}
		}
	}
}

// --- Format & Version Info (BCH) ---

func bchFormatInfo(level Level, mask int) int {
	// EC format bits: L=01, M=00
	ecBits := 0b01
	if level == LevelM {
		ecBits = 0b00
	}
	data := (ecBits << 3) | (mask & 0x7)
	rem := data << 10
	const poly = 0b10100110111
	for i := 14; i >= 10; i-- {
		if (rem>>uint(i))&1 != 0 {
			rem ^= poly << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ 0b101010000010010
}

func writeFormatInfo(grid [][]bool, size int, level Level, mask int) {
	bits := bchFormatInfo(level, mask)
	bit := func(i int) bool { return (bits>>uint(i))&1 == 1 }

	// Copy 1: around top-left finder
	// LSB (bit 0) -> (8, size-1) / (0, 8); MSB (bit 14) -> (8, 0) / (size-1, 8)
	// Per ISO/IEC 18004 Fig. 25:
	for i := 0; i <= 5; i++ {
		grid[8][i] = bit(14 - i)
	}
	grid[8][7] = bit(8)
	grid[8][8] = bit(7)
	grid[7][8] = bit(6)
	for i := 0; i <= 5; i++ {
		grid[5-i][8] = bit(5 - i)
	}

	// Copy 2: bottom-left (col 8) and top-right (row 8)
	for i := 0; i < 7; i++ {
		grid[size-1-i][8] = bit(14 - i)
	}
	for i := 0; i < 8; i++ {
		grid[8][size-8+i] = bit(7 - i)
	}
}

func bchVersionInfo(version int) int {
	rem := version << 12
	const poly = 0b1111100100101
	for i := 17; i >= 12; i-- {
		if (rem>>uint(i))&1 != 0 {
			rem ^= poly << uint(i-12)
		}
	}
	return (version << 12) | rem
}

func writeVersionInfo(grid [][]bool, size, version int) {
	bits := bchVersionInfo(version)
	for i := 0; i < 18; i++ {
		b := (bits>>uint(i))&1 == 1
		r := i / 3
		c := size - 11 + (i % 3)
		grid[r][c] = b
		grid[c][r] = b
	}
}

// --- ISO/IEC 18004 Mask Penalty ---

func computePenalty(grid [][]bool, size int) int {
	penalty := 0

	// N1: adjacent same-color modules in row or column
	for r := 0; r < size; r++ {
		run := 1
		for c := 1; c < size; c++ {
			if grid[r][c] == grid[r][c-1] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + (run - 5)
		}
	}
	for c := 0; c < size; c++ {
		run := 1
		for r := 1; r < size; r++ {
			if grid[r][c] == grid[r-1][c] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + (run - 5)
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + (run - 5)
		}
	}

	// N2: 2x2 blocks of same color
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := grid[r][c]
			if grid[r][c+1] == v && grid[r+1][c] == v && grid[r+1][c+1] == v {
				penalty += 3
			}
		}
	}

	// N3: finder-like patterns (1:1:3:1:1 with 4 light modules on either side)
	patternA := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	patternB := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	for r := 0; r < size; r++ {
		for c := 0; c <= size-11; c++ {
			matchA, matchB := true, true
			for k := 0; k < 11; k++ {
				if grid[r][c+k] != patternA[k] {
					matchA = false
				}
				if grid[r][c+k] != patternB[k] {
					matchB = false
				}
			}
			if matchA || matchB {
				penalty += 40
			}
		}
	}
	for c := 0; c < size; c++ {
		for r := 0; r <= size-11; r++ {
			matchA, matchB := true, true
			for k := 0; k < 11; k++ {
				if grid[r+k][c] != patternA[k] {
					matchA = false
				}
				if grid[r+k][c] != patternB[k] {
					matchB = false
				}
			}
			if matchA || matchB {
				penalty += 40
			}
		}
	}

	// N4: dark module ratio deviation from 50%
	dark := 0
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if grid[r][c] {
				dark++
			}
		}
	}
	total := size * size
	pct := (dark * 100) / total
	prev5 := (pct / 5) * 5
	next5 := prev5 + 5
	d1 := abs(prev5-50) / 5
	d2 := abs(next5-50) / 5
	if d1 < d2 {
		penalty += d1 * 10
	} else {
		penalty += d2 * 10
	}

	return penalty
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
