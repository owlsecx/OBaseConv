package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

func runIntToBytes(value string, width int) (*Report, error) {
	n, _, err := parseBig(value, 0)
	if err != nil {
		return nil, err
	}
	r := newReport("Integer → Bytes", value)
	widths := []int{1, 2, 4, 8, 16}
	if width > 0 {
		widths = []int{width}
	}
	var rows [][]string
	for _, w := range widths {
		bitsW := uint(w * 8)
		mod := new(big.Int).Lsh(big.NewInt(1), bitsW)
		minS := new(big.Int).Neg(new(big.Int).Rsh(mod, 1))
		if n.Cmp(minS) < 0 || n.Cmp(mod) >= 0 {
			continue
		}
		u := new(big.Int).Set(n)
		if u.Sign() < 0 {
			u.Add(u, mod)
		}
		be := u.FillBytes(make([]byte, w))
		le := append([]byte(nil), be...)
		for i, j := 0, len(le)-1; i < j; i, j = i+1, j-1 {
			le[i], le[j] = le[j], le[i]
		}
		rows = append(rows, []string{fmt.Sprintf("%d-bit", bitsW), hexSpaced(be), hexSpaced(le)})
	}
	if len(rows) == 0 {
		return nil, errors.New("value does not fit in 128 bits")
	}
	r.AddHL("Value", n.String())
	r.SetTable([]string{"Width", "Big-endian", "Little-endian"}, rows)
	r.Copy = rows[0][1]
	return r, nil
}

func runBytesToInts(hexIn string) (*Report, error) {
	b, err := decodeHexLoose(hexIn)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("no bytes")
	}
	r := newReport("Bytes → Numbers", hexSpaced(b))
	r.Add("Bytes", strconv.Itoa(len(b)))
	var rows [][]string
	add := func(name string, be, le string) { rows = append(rows, []string{name, be, le}) }
	if len(b) >= 1 {
		add("uint8 / int8", fmt.Sprintf("%d / %d", b[0], int8(b[0])), "")
	}
	if len(b) >= 2 {
		bv, lv := binary.BigEndian.Uint16(b), binary.LittleEndian.Uint16(b)
		add("uint16", strconv.FormatUint(uint64(bv), 10), strconv.FormatUint(uint64(lv), 10))
		add("int16", strconv.Itoa(int(int16(bv))), strconv.Itoa(int(int16(lv))))
	}
	if len(b) >= 4 {
		bv, lv := binary.BigEndian.Uint32(b), binary.LittleEndian.Uint32(b)
		add("uint32", strconv.FormatUint(uint64(bv), 10), strconv.FormatUint(uint64(lv), 10))
		add("int32", strconv.Itoa(int(int32(bv))), strconv.Itoa(int(int32(lv))))
		add("float32", fmtFloat(float64(math.Float32frombits(bv))), fmtFloat(float64(math.Float32frombits(lv))))
		add("IPv4", fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]), fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]))
		add("Unix time", unixStr(int64(bv)), unixStr(int64(lv)))
	}
	if len(b) >= 8 {
		bv, lv := binary.BigEndian.Uint64(b), binary.LittleEndian.Uint64(b)
		add("uint64", strconv.FormatUint(bv, 10), strconv.FormatUint(lv, 10))
		add("int64", strconv.FormatInt(int64(bv), 10), strconv.FormatInt(int64(lv), 10))
		add("float64", fmtFloat(math.Float64frombits(bv)), fmtFloat(math.Float64frombits(lv)))
	}
	n := new(big.Int).SetBytes(b)
	r.AddHL("As big integer", groupDigitsBig(n))
	r.SetTable([]string{"Type", "Big-endian", "Little-endian"}, rows)
	if len(b) > 8 {
		r.Note("Fixed-width types use the first bytes of the input.")
	}
	return r, nil
}

func unixStr(v int64) string {
	t := time.Unix(v, 0).UTC()
	if t.Year() < 1971 || t.Year() > 2106 {
		return "-"
	}
	return t.Format("2006-01-02 15:04:05")
}

func fmtFloat(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Sprint(f)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func runFloat(value string) (*Report, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid number %q", value)
	}
	r := newReport("Float → IEEE-754", value)
	f32 := float32(f)
	b32 := math.Float32bits(f32)
	b64 := math.Float64bits(f)
	be32, be64 := binary.BigEndian.AppendUint32(nil, b32), binary.BigEndian.AppendUint64(nil, b64)
	le32, le64 := binary.LittleEndian.AppendUint32(nil, b32), binary.LittleEndian.AppendUint64(nil, b64)
	r.AddHL("float32 hex", "0x"+hexCase(fmt.Sprintf("%08x", b32)))
	r.AddHL("float64 hex", "0x"+hexCase(fmt.Sprintf("%016x", b64)))
	rows := [][]string{
		{"float32", fmtFloat(float64(f32)), hexSpaced(be32), hexSpaced(le32),
			fmt.Sprintf("%d | %08b | %023b", b32>>31, (b32>>23)&0xff, b32&0x7fffff)},
		{"float64", fmtFloat(f), hexSpaced(be64), hexSpaced(le64),
			fmt.Sprintf("%d | %011b | %052b", b64>>63, (b64>>52)&0x7ff, b64&0xfffffffffffff)},
	}
	r.SetTable([]string{"Type", "Stored value", "Big-endian", "Little-endian", "Sign | Exponent | Mantissa"}, rows)
	if float64(f32) != f {
		r.Note(fmt.Sprintf("float32 cannot hold %s exactly; it stores %s.", value, fmtFloat(float64(f32))))
	}
	r.Copy = "0x" + fmt.Sprintf("%016x", b64)
	return r, nil
}

func runChars(text string) (*Report, error) {
	if text == "" {
		return nil, errors.New("empty text")
	}
	r := newReport("Unicode Inspector", trunc(text, 60))
	var rows [][]string
	count := 0
	for _, ch := range text {
		count++
		if count > 300 {
			break
		}
		u8 := []byte(string(ch))
		u16 := utf16.Encode([]rune{ch})
		u16s := make([]string, len(u16))
		for i, u := range u16 {
			u16s[i] = hexCase(fmt.Sprintf("%04x", u))
		}
		disp := string(ch)
		if !unicode.IsPrint(ch) {
			disp = strconv.QuoteRune(ch)
		}
		rows = append(rows, []string{disp, fmt.Sprintf("U+%04X", ch), strconv.Itoa(int(ch)), hexSpaced(u8),
			strings.Join(u16s, " "), charCategory(ch)})
	}
	r.AddHL("Characters", strconv.Itoa(utf8.RuneCountInString(text)))
	r.Add("UTF-8 bytes", strconv.Itoa(len(text)))
	r.Add("UTF-16 units", strconv.Itoa(len(utf16.Encode([]rune(text)))))
	r.SetTable([]string{"Char", "Code point", "Decimal", "UTF-8", "UTF-16", "Category"}, rows)
	if count > 300 {
		r.Note("Only the first 300 characters are listed.")
	}
	return r, nil
}

func charCategory(r rune) string {
	switch {
	case unicode.IsUpper(r):
		return "letter (upper)"
	case unicode.IsLower(r):
		return "letter (lower)"
	case unicode.IsLetter(r):
		return "letter"
	case unicode.IsDigit(r):
		return "digit"
	case unicode.IsSpace(r):
		return "whitespace"
	case unicode.IsPunct(r):
		return "punctuation"
	case unicode.IsSymbol(r):
		return "symbol"
	case unicode.IsControl(r):
		return "control"
	case unicode.Is(unicode.Mn, r):
		return "combining mark"
	default:
		return "other"
	}
}

var calcRe = regexp.MustCompile(`^\s*(~)?\s*(\S+)\s*(?:(\*\*|<<|>>|&\^|[-+*/%&|^])\s*(\S+))?\s*$`)

func runCalc(expr string) (*Report, error) {
	m := calcRe.FindStringSubmatch(expr)
	if m == nil {
		return nil, errors.New(`use "A op B" (ops: + - * / % ** & | ^ &^ << >>) or "~A"`)
	}
	a, _, err := parseBig(m[2], 0)
	if err != nil {
		return nil, err
	}
	res := new(big.Int)
	switch {
	case m[1] == "~" && m[3] == "":
		mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(CFG.NotWidth)), big.NewInt(1))
		u := new(big.Int).Set(a)
		if u.Sign() < 0 {
			u.Add(u, new(big.Int).Add(mask, big.NewInt(1)))
		}
		res.Xor(u, mask)
	case m[1] == "~":
		return nil, errors.New("~ is unary: use it alone, e.g. ~0x0F")
	case m[3] == "":
		res.Set(a)
	default:
		b, _, err := parseBig(m[4], 0)
		if err != nil {
			return nil, err
		}
		switch m[3] {
		case "+":
			res.Add(a, b)
		case "-":
			res.Sub(a, b)
		case "*":
			res.Mul(a, b)
		case "/", "%":
			if b.Sign() == 0 {
				return nil, errors.New("division by zero")
			}
			if m[3] == "/" {
				res.Quo(a, b)
			} else {
				res.Rem(a, b)
			}
		case "**":
			if b.Sign() < 0 || b.BitLen() > 20 {
				return nil, errors.New("exponent must be between 0 and 1,000,000")
			}
			res.Exp(a, b, nil)
			if res.BitLen() > 1<<20 {
				return nil, errors.New("result is too large")
			}
		case "&":
			res.And(a, b)
		case "|":
			res.Or(a, b)
		case "^":
			res.Xor(a, b)
		case "&^":
			res.AndNot(a, b)
		case "<<", ">>":
			if b.Sign() < 0 || !b.IsInt64() || b.Int64() > 1<<16 {
				return nil, errors.New("shift must be between 0 and 65536")
			}
			if m[3] == "<<" {
				res.Lsh(a, uint(b.Int64()))
			} else {
				res.Rsh(a, uint(b.Int64()))
			}
		}
	}
	r := newReport("Bitwise Calculator", strings.TrimSpace(expr))
	r.AddHL("Result", res.String())
	r.Add("Hex", signText(res, 16))
	if m[1] == "~" {
		r.Note(fmt.Sprintf("NOT uses a %d-bit width (change it in Settings).", CFG.NotWidth))
	}
	r.SetTable([]string{"Representation", "Value"}, numberRows(res, 0))
	r.Copy = res.String()
	return r, nil
}
