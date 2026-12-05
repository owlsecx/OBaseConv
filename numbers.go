package main

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var baseNames = map[string]int{
	"bin": 2, "binary": 2, "b": 2, "oct": 8, "octal": 8, "o": 8,
	"dec": 10, "decimal": 10, "d": 10, "hex": 16, "hexadecimal": 16, "h": 16, "x": 16,
	"auto": 0, "": 0,
}

// parseBase accepts names (bin/oct/dec/hex/auto) or a number 2–62.
func parseBase(s string) (int, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if b, ok := baseNames[s]; ok {
		return b, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 2 || n > 62 {
		return 0, fmt.Errorf("invalid base %q (use 2–62, bin, oct, dec, hex or auto)", s)
	}
	return n, nil
}

// parseBig parses a number in base (0 = detect from prefix, default decimal).
// It accepts a sign, underscores, spaces and 0x/0b/0o prefixes.
func parseBig(s string, base int) (*big.Int, int, error) {
	t := strings.NewReplacer("_", "", " ", "", "\t", "").Replace(strings.TrimSpace(s))
	neg := false
	if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+") {
		neg = t[0] == '-'
		t = t[1:]
	}
	lower := strings.ToLower(t)
	prefix := map[string]int{"0x": 16, "0b": 2, "0o": 8}
	if len(lower) > 2 {
		if pb, ok := prefix[lower[:2]]; ok && (base == 0 || base == pb) {
			base, t = pb, t[2:]
		}
	}
	if base == 0 {
		base = 10
		if strings.HasSuffix(lower, "h") && len(lower) > 1 && isHexStr(lower[:len(lower)-1]) {
			base, t = 16, t[:len(t)-1]
		}
	}
	if t == "" {
		return nil, base, errors.New("empty number")
	}
	n, ok := new(big.Int).SetString(t, base)
	if !ok {
		return nil, base, fmt.Errorf("%q is not a valid base-%d number", s, base)
	}
	if neg {
		n.Neg(n)
	}
	return n, base, nil
}

func isHexStr(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

func hexCase(s string) string {
	if CFG.HexUpper {
		return strings.ToUpper(s)
	}
	return strings.ToLower(s)
}

func groupFromRight(s string, n int, sep string) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	var parts []string
	for len(s) > n {
		parts = append([]string{s[len(s)-n:]}, parts...)
		s = s[:len(s)-n]
	}
	return strings.Join(append([]string{s}, parts...), sep)
}

func padTo(s string, multiple int) string {
	if multiple <= 0 || len(s)%multiple == 0 {
		return s
	}
	return strings.Repeat("0", multiple-len(s)%multiple) + s
}

func signText(n *big.Int, base int) string {
	t := new(big.Int).Abs(n).Text(base)
	if base == 16 {
		t = hexCase(t)
	}
	if n.Sign() < 0 {
		return "-" + t
	}
	return t
}

// numberRows renders n in every common base plus bit-level facts.
func numberRows(n *big.Int, extra int) [][]string {
	abs := new(big.Int).Abs(n)
	bin := abs.Text(2)
	if CFG.BinGroup > 0 {
		bin = groupFromRight(padTo(bin, CFG.BinGroup), CFG.BinGroup, " ")
	}
	if n.Sign() < 0 {
		bin = "-" + bin
	}
	rows := [][]string{
		{"Binary (2)", bin},
		{"Octal (8)", signText(n, 8)},
		{"Decimal (10)", groupDigitsBig(n)},
		{"Hexadecimal (16)", signText(n, 16)},
		{"Base32 (radix)", signText(n, 32)},
		{"Base36", signText(n, 36)},
		{"Base62", signText(n, 62)},
	}
	if extra >= 2 && extra <= 62 && extra != 2 && extra != 8 && extra != 10 && extra != 16 && extra != 32 && extra != 36 && extra != 62 {
		rows = append(rows, []string{fmt.Sprintf("Base%d", extra), signText(n, extra)})
	}
	bl := abs.BitLen()
	rows = append(rows,
		[]string{"Bit length", fmt.Sprintf("%d bits · %d byte(s)", bl, (bl+7)/8)},
		[]string{"Set bits (popcount)", strconv.Itoa(popCount(abs))},
	)
	for _, w := range []uint{8, 16, 32, 64, 128} {
		if tc := twosComplement(n, w); tc != "" {
			rows = append(rows, []string{fmt.Sprintf("%d-bit", w), tc})
		}
	}
	if n.Sign() > 0 && bl <= 256 {
		be := abs.Bytes()
		le := append([]byte(nil), be...)
		for i, j := 0, len(le)-1; i < j; i, j = i+1, j-1 {
			le[i], le[j] = le[j], le[i]
		}
		rows = append(rows, []string{"Bytes (big-endian)", hexSpaced(be)}, []string{"Bytes (little-endian)", hexSpaced(le)})
		if printableRatio(be) == 1 && utf8.Valid(be) {
			rows = append(rows, []string{"As text", strconv.Quote(string(be))})
		}
	}
	if n.IsInt64() {
		v := n.Int64()
		if v > 0 && v < 1<<40 {
			if t := time.Unix(v, 0).UTC(); t.Year() >= 1990 && t.Year() <= 2100 {
				rows = append(rows, []string{"As Unix time", t.Format("2006-01-02 15:04:05 UTC")})
			}
		}
	}
	return rows
}

func groupDigitsBig(n *big.Int) string {
	s := new(big.Int).Abs(n).String()
	s = groupFromRight(s, 3, ",")
	if n.Sign() < 0 {
		return "-" + s
	}
	return s
}

func popCount(n *big.Int) int {
	c := 0
	for _, w := range n.Bits() {
		c += bits.OnesCount(uint(w))
	}
	return c
}

// twosComplement describes n as a w-bit two's-complement value, or "" if it doesn't fit.
func twosComplement(n *big.Int, w uint) string {
	mod := new(big.Int).Lsh(big.NewInt(1), w)
	half := new(big.Int).Rsh(mod, 1)
	minS := new(big.Int).Neg(half)
	if n.Cmp(minS) < 0 || n.Cmp(mod) >= 0 {
		return ""
	}
	u := new(big.Int).Set(n)
	if u.Sign() < 0 {
		u.Add(u, mod)
	}
	s := new(big.Int).Set(u)
	if s.Cmp(half) >= 0 {
		s.Sub(s, mod)
	}
	hx := hexCase(fmt.Sprintf("%0*s", int(w/4), u.Text(16)))
	return fmt.Sprintf("0x%s  unsigned %s  signed %s", hx, u.String(), s.String())
}

func hexSpaced(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = hexCase(fmt.Sprintf("%02x", c))
	}
	return strings.Join(parts, " ")
}

func runNumber(input string, base, extra int) (*Report, error) {
	n, used, err := parseBig(input, base)
	if err != nil {
		return nil, err
	}
	r := newReport("Number → All Bases", input)
	r.AddHL("Decimal", n.String())
	r.Add("Parsed as", fmt.Sprintf("base %d", used))
	r.SetTable([]string{"Representation", "Value"}, numberRows(n, extra))
	r.Copy = n.String()
	return r, nil
}

func runRadix(value string, from, to int) (*Report, error) {
	if to < 2 || to > 62 {
		return nil, errors.New("target base must be 2–62")
	}
	n, used, err := parseBig(value, from)
	if err != nil {
		return nil, err
	}
	out := signText(n, to)
	r := newReport("Radix Convert", fmt.Sprintf("%s (base %d → %d)", value, used, to))
	r.AddHL(fmt.Sprintf("Base %d", to), out)
	r.Add(fmt.Sprintf("Base %d (input)", used), signText(n, used))
	r.Add("Decimal", groupDigitsBig(n))
	r.Copy = out
	return r, nil
}
