package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

func runEncodeAll(data []byte, label string) *Report {
	r := newReport("Encode — all formats", label)
	r.Add("Input size", fmt.Sprintf("%s bytes", groupDigits(int64(len(data)))))
	var rows [][]string
	var body strings.Builder
	for _, c := range codecs {
		out, err := c.enc(data)
		if err != nil {
			rows = append(rows, []string{c.name, color("n/a — "+err.Error(), cDim)})
			continue
		}
		rows = append(rows, []string{c.name, trunc(strings.ReplaceAll(out, "\n", "⏎"), CFG.Preview)})
		fmt.Fprintf(&body, "[%s]\n%s\n\n", c.name, out)
	}
	r.SetTable([]string{"Format", "Output"}, rows)
	r.Body = body.String()
	r.Copy = body.String()
	return r
}

func runEncode(data []byte, label, format string) (*Report, string, error) {
	c := findCodec(format)
	if c == nil {
		return nil, "", fmt.Errorf("unknown format %q (see --list)", format)
	}
	out, err := c.enc(data)
	if err != nil {
		return nil, "", err
	}
	r := newReport("Encode — "+c.name, label)
	r.Add("Format", c.desc)
	r.Add("Input size", fmt.Sprintf("%s bytes", groupDigits(int64(len(data)))))
	r.Add("Output size", fmt.Sprintf("%s chars", groupDigits(int64(len(out)))))
	r.Body = out
	r.Copy = out
	return r, out, nil
}

// describeBytes summarises decoded output (text preview, hex, size).
func describeBytes(r *Report, b []byte) {
	r.Add("Output size", fmt.Sprintf("%s bytes", groupDigits(int64(len(b)))))
	pr := printableRatio(b)
	if pr >= 0.95 && utf8.Valid(b) {
		r.AddHL("As text", trunc(strings.ReplaceAll(string(b), "\n", "⏎"), CFG.Preview*2))
		r.Body = string(b)
		r.Copy = string(b)
	} else {
		r.Add("Printable", fmt.Sprintf("%.0f%% — binary data", pr*100))
		r.Body = hexdumpString(b, 512)
		r.Copy = hex.EncodeToString(b)
	}
	r.Add("As hex", trunc(hexCase(hex.EncodeToString(b)), CFG.Preview*2))
	r.AddRaw("Entropy", fmt.Sprintf("%.3f bits/byte", shannonEntropy(b)), shannonEntropy(b), "bpb", false)
	if kind := sniffMagic(b); kind != "" {
		r.AddHL("Looks like", kind)
	}
}

func hexdumpString(b []byte, limit int) string {
	var out strings.Builder
	n := min(len(b), limit)
	for i := 0; i < n; i += 16 {
		chunk := b[i:min(i+16, n)]
		fmt.Fprintf(&out, "%08x  ", i)
		for j := 0; j < 16; j++ {
			if j < len(chunk) {
				fmt.Fprintf(&out, "%02x ", chunk[j])
			} else {
				out.WriteString("   ")
			}
			if j == 7 {
				out.WriteByte(' ')
			}
		}
		out.WriteString(" |")
		for _, c := range chunk {
			if c >= 32 && c < 127 {
				out.WriteByte(c)
			} else {
				out.WriteByte('.')
			}
		}
		out.WriteString("|\n")
	}
	if len(b) > limit {
		fmt.Fprintf(&out, "… %s more bytes\n", groupDigits(int64(len(b)-limit)))
	}
	return out.String()
}

var magics = []struct {
	sig  []byte
	name string
}{
	{[]byte{0x1f, 0x8b}, "gzip data (try recipe: gunzip)"},
	{[]byte{0x78, 0x9c}, "zlib data (try recipe: unzlib)"},
	{[]byte{0x78, 0xda}, "zlib data (try recipe: unzlib)"},
	{[]byte{0x78, 0x01}, "zlib data (try recipe: unzlib)"},
	{[]byte("PK\x03\x04"), "ZIP archive"},
	{[]byte("\x89PNG"), "PNG image"},
	{[]byte{0xff, 0xd8, 0xff}, "JPEG image"},
	{[]byte("GIF8"), "GIF image"},
	{[]byte("%PDF"), "PDF document"},
	{[]byte("\x7fELF"), "ELF executable"},
	{[]byte("MZ"), "Windows PE executable"},
	{[]byte("BZh"), "bzip2 data"},
	{[]byte{0xfd, '7', 'z', 'X', 'Z'}, "xz data"},
	{[]byte("7z\xbc\xaf"), "7-Zip archive"},
	{[]byte("Rar!"), "RAR archive"},
	{[]byte{0x30, 0x82}, "DER / ASN.1 (certificate or key)"},
}

func sniffMagic(b []byte) string {
	for _, m := range magics {
		if bytes.HasPrefix(b, m.sig) {
			return m.name
		}
	}
	t := strings.TrimSpace(string(b))
	if (strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}")) || (strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]")) {
		if json.Valid([]byte(t)) {
			return "JSON"
		}
	}
	if strings.HasPrefix(t, "-----BEGIN ") {
		return "PEM block"
	}
	return ""
}

func runDecode(input, format string) (*Report, []byte, error) {
	c := findCodec(format)
	if c == nil {
		return nil, nil, fmt.Errorf("unknown format %q (see --list)", format)
	}
	b, err := c.dec(input)
	if err != nil {
		return nil, nil, fmt.Errorf("%s decode failed: %v", c.name, err)
	}
	r := newReport("Decode — "+c.name, trunc(input, 80))
	r.Add("Format", c.desc)
	r.Add("Input size", fmt.Sprintf("%s chars", groupDigits(int64(len(input)))))
	describeBytes(r, b)
	return r, b, nil
}

type candidate struct {
	c     *codec
	out   []byte
	score float64
}

// detect ranks every decoder that accepts the input.
func detect(input string) []candidate {
	t := strings.TrimSpace(input)
	if t == "" {
		return nil
	}
	compact := stripSpace(t)
	// words separated by spaces are text, not a wrapped base-N blob
	innerSpaces := strings.ContainsAny(t, " \t")
	var out []candidate
	seen := map[string]bool{}
	for _, c := range codecs {
		if c.charset == nil {
			continue
		}
		switch c.name {
		case "base32", "base32hex", "base58", "base62", "base64", "base64url", "z85", "hex", "base45":
			if innerSpaces {
				continue
			}
		}
		subject := compact
		switch c.name {
		case "hexspace", "carray", "bin", "oct", "dec", "url", "html", "unicode", "qp", "uu", "ascii85":
			subject = t
		}
		if !c.charset.MatchString(subject) {
			continue
		}
		b, err := c.dec(t)
		if err != nil || len(b) == 0 || bytes.Equal(b, []byte(t)) {
			continue
		}
		key := string(b)
		if seen[key] {
			continue // same output already credited to a more specific codec
		}
		pr := printableRatio(b)
		score := 0.65*pr + c.weight
		if utf8.Valid(b) && pr > 0.95 {
			score += 0.10
		}
		if sniffMagic(b) != "" {
			score += 0.30
		}
		switch c.name {
		case "base64", "base64url":
			if len(compact)%4 == 0 {
				score += 0.05
			}
			if isHexStr(compact) {
				score -= 0.3
			}
		case "base32":
			if len(compact)%8 == 0 {
				score += 0.1
			}
		case "base58", "base62", "base45", "z85", "base32hex":
			if pr < 0.9 && sniffMagic(b) == "" {
				score -= 0.25
			}
		case "dec", "oct":
			if pr < 0.9 {
				score -= 0.2
			}
		}
		seen[key] = true
		out = append(out, candidate{c, b, score})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].score > out[j].score })
	return out
}

func confidence(score float64) float64 { return math.Max(1, math.Min(99, score/1.15*100)) }

func previewBytes(b []byte, n int) string {
	if printableRatio(b) >= 0.9 && utf8.Valid(b) {
		return trunc(strings.ReplaceAll(string(b), "\n", "⏎"), n)
	}
	return "hex: " + trunc(hex.EncodeToString(b), n-5)
}

// identifyExtra recognises well-known token shapes that are not encodings.
func identifyExtra(t string) []string {
	var notes []string
	c := stripSpace(t)
	if isHexStr(c) {
		switch len(c) {
		case 32:
			notes = append(notes, "32 hex digits — could be an MD5 / NTLM digest (hashes cannot be decoded)")
		case 40:
			notes = append(notes, "40 hex digits — could be a SHA-1 digest")
		case 64:
			notes = append(notes, "64 hex digits — could be a SHA-256 digest")
		case 128:
			notes = append(notes, "128 hex digits — could be a SHA-512 digest")
		}
	}
	if regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(c) {
		notes = append(notes, "UUID format")
	}
	if p := strings.Split(c, "."); len(p) == 3 && strings.HasPrefix(c, "eyJ") {
		if h, err := base64.RawURLEncoding.DecodeString(p[0]); err == nil && json.Valid(h) {
			pl, _ := base64.RawURLEncoding.DecodeString(p[1])
			notes = append(notes, "JWT token — header "+string(h)+"  payload "+trunc(string(pl), 120))
		}
	}
	if strings.HasPrefix(c, "$2a$") || strings.HasPrefix(c, "$2b$") || strings.HasPrefix(c, "$2y$") {
		notes = append(notes, "bcrypt password hash")
	}
	return notes
}

func runDetect(input string) (*Report, error) {
	cands := detect(input)
	r := newReport("Auto-Detect", trunc(input, 80))
	notes := identifyExtra(input)
	for _, n := range notes {
		r.Note(n)
	}
	if len(cands) == 0 {
		if len(notes) == 0 {
			return nil, errors.New("no decoder accepted this input — it may be plain text, a hash, or encrypted data")
		}
		r.AddHL("Best match", "not an encoding")
		return r, nil
	}
	best := cands[0]
	if confidence(best.score) < 50 && printableRatio(best.out) < 0.6 && sniffMagic(best.out) == "" {
		r.Note("Low confidence — the input may be plain text, a hash, or encrypted data.")
	}
	r.AddHL("Best match", fmt.Sprintf("%s  (%.0f%%)", best.c.name, confidence(best.score)))
	r.Add("Decoded", previewBytes(best.out, CFG.Preview*2))
	var rows [][]string
	for i, c := range cands {
		if i >= 12 {
			break
		}
		conf := confidence(c.score)
		clr := cRed
		if conf >= 70 {
			clr = cGreen
		} else if conf >= 45 {
			clr = cYellow
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), c.c.name, color(fmt.Sprintf("%3.0f%%", conf), clr), previewBytes(c.out, CFG.Preview)})
	}
	r.SetTable([]string{"#", "Encoding", "Confidence", "Decoded preview"}, rows)
	if printableRatio(best.out) >= 0.9 {
		r.Copy = string(best.out)
	} else {
		r.Copy = hex.EncodeToString(best.out)
	}
	return r, nil
}

type layer struct {
	codec string
	out   []byte
}

func unwrapLayers(input string, maxLayers int) []layer {
	var layers []layer
	cur := strings.TrimSpace(input)
	for i := 0; i < maxLayers; i++ {
		cands := detect(cur)
		if len(cands) == 0 {
			break
		}
		best := cands[0]
		if confidence(best.score) < 55 {
			break
		}
		layers = append(layers, layer{best.c.name, best.out})
		if !utf8.Valid(best.out) || printableRatio(best.out) < 0.9 {
			break
		}
		next := strings.TrimSpace(string(best.out))
		if next == cur {
			break
		}
		cur = next
	}
	return layers
}

func runUnwrap(input string) (*Report, []byte, error) {
	layers := unwrapLayers(input, 16)
	if len(layers) == 0 {
		return nil, nil, errors.New("no encoding layer detected")
	}
	r := newReport("Unwrap Layers", trunc(input, 80))
	chain := make([]string, len(layers))
	var rows [][]string
	for i, l := range layers {
		chain[i] = l.codec
		rows = append(rows, []string{strconv.Itoa(i + 1), l.codec, groupDigits(int64(len(l.out))), previewBytes(l.out, CFG.Preview)})
	}
	final := layers[len(layers)-1].out
	r.AddHL("Layers", fmt.Sprintf("%d  (%s)", len(layers), strings.Join(chain, " → ")))
	r.Add("Recipe", strings.Join(func() []string {
		s := make([]string, len(chain))
		for i, c := range chain {
			s[i] = c + "-decode"
		}
		return s
	}(), ","))
	r.SetTable([]string{"Layer", "Encoding", "Bytes", "Result"}, rows)
	describeBytes(r, final)
	return r, final, nil
}
