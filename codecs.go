package main

import (
	"bytes"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"math/big"
	"mime/quotedprintable"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

type codec struct {
	name    string
	aliases []string
	desc    string
	enc     func([]byte) (string, error)
	dec     func(string) ([]byte, error)
	charset *regexp.Regexp // allowed characters for detection (nil = skip auto-detect)
	weight  float64        // specificity bonus used by auto-detect
}

var codecs []*codec

func findCodec(name string) *codec {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, c := range codecs {
		if c.name == name {
			return c
		}
		for _, a := range c.aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// decodeHexLoose accepts "deadbeef", "de ad be ef", "de:ad", "0xde,0xad", "\xde\xad".
func decodeHexLoose(s string) ([]byte, error) {
	t := strings.NewReplacer("0x", "", "0X", "", `\x`, "", `\X`, "", ":", "", ",", "", "-", "", "{", "", "}", "", ";", "").Replace(s)
	t = stripSpace(t)
	if len(t)%2 == 1 {
		return nil, errors.New("hex input has an odd number of digits")
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %v", err)
	}
	return b, nil
}

func tokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
}

func decodeTokens(s string, base int, digits string) ([]byte, error) {
	toks := tokens(s)
	if len(toks) == 1 && len(toks[0]) > 8 && base == 2 && len(toks[0])%8 == 0 {
		// unspaced binary stream
		var parts []string
		for i := 0; i < len(toks[0]); i += 8 {
			parts = append(parts, toks[0][i:i+8])
		}
		toks = parts
	}
	if len(toks) == 0 {
		return nil, errors.New("empty input")
	}
	out := make([]byte, 0, len(toks))
	for _, t := range toks {
		t = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(t), "0b"), "0o")
		if t == "" || strings.Trim(t, digits) != "" {
			return nil, fmt.Errorf("invalid token %q", t)
		}
		v, err := strconv.ParseUint(t, base, 16)
		if err != nil || v > 255 {
			return nil, fmt.Errorf("token %q is not a byte value", t)
		}
		out = append(out, byte(v))
	}
	return out, nil
}

func joinBytes(b []byte, f func(byte) string, sep string) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = f(c)
	}
	return strings.Join(parts, sep)
}

const (
	b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	b62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b45Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
	z85Alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
)

// bigAlphaEncode encodes bytes as a big number in a custom alphabet,
// keeping leading zero bytes as leading zero digits (Base58 style).
func bigAlphaEncode(b []byte, alpha string) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	x := new(big.Int).SetBytes(b)
	base := big.NewInt(int64(len(alpha)))
	mod := new(big.Int)
	var out []byte
	for x.Sign() > 0 {
		x.DivMod(x, base, mod)
		out = append(out, alpha[mod.Int64()])
	}
	for i := 0; i < zeros; i++ {
		out = append(out, alpha[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func bigAlphaDecode(s, alpha, name string) ([]byte, error) {
	s = stripSpace(s)
	if s == "" {
		return nil, errors.New("empty input")
	}
	x := new(big.Int)
	base := big.NewInt(int64(len(alpha)))
	for _, r := range s {
		i := strings.IndexRune(alpha, r)
		if i < 0 {
			return nil, fmt.Errorf("invalid %s character %q", name, r)
		}
		x.Mul(x, base)
		x.Add(x, big.NewInt(int64(i)))
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == alpha[0] {
		zeros++
	}
	return append(make([]byte, zeros), x.Bytes()...), nil
}

func base45Encode(b []byte) string {
	var out strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		n := int(b[i])*256 + int(b[i+1])
		out.WriteByte(b45Alphabet[n%45])
		out.WriteByte(b45Alphabet[(n/45)%45])
		out.WriteByte(b45Alphabet[n/2025])
	}
	if len(b)%2 == 1 {
		n := int(b[len(b)-1])
		out.WriteByte(b45Alphabet[n%45])
		out.WriteByte(b45Alphabet[n/45])
	}
	return out.String()
}

func base45Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty input")
	}
	vals := make([]int, len(s))
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(b45Alphabet, s[i])
		if v < 0 {
			return nil, fmt.Errorf("invalid Base45 character %q", s[i])
		}
		vals[i] = v
	}
	if len(vals)%3 == 1 {
		return nil, errors.New("invalid Base45 length")
	}
	var out []byte
	for i := 0; i+2 < len(vals); i += 3 {
		n := vals[i] + vals[i+1]*45 + vals[i+2]*2025
		if n > 0xFFFF {
			return nil, errors.New("invalid Base45 group")
		}
		out = append(out, byte(n>>8), byte(n))
	}
	if len(vals)%3 == 2 {
		n := vals[len(vals)-2] + vals[len(vals)-1]*45
		if n > 0xFF {
			return nil, errors.New("invalid Base45 tail")
		}
		out = append(out, byte(n))
	}
	return out, nil
}

func z85Encode(b []byte) (string, error) {
	if len(b)%4 != 0 {
		return "", errors.New("Z85 needs a length that is a multiple of 4 bytes")
	}
	var out strings.Builder
	for i := 0; i < len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i:])
		var chunk [5]byte
		for j := 4; j >= 0; j-- {
			chunk[j] = z85Alphabet[v%85]
			v /= 85
		}
		out.Write(chunk[:])
	}
	return out.String(), nil
}

func z85Decode(s string) ([]byte, error) {
	s = stripSpace(s)
	if s == "" || len(s)%5 != 0 {
		return nil, errors.New("Z85 input length must be a multiple of 5")
	}
	out := make([]byte, 0, len(s)/5*4)
	for i := 0; i < len(s); i += 5 {
		var v uint64
		for j := 0; j < 5; j++ {
			k := strings.IndexByte(z85Alphabet, s[i+j])
			if k < 0 {
				return nil, fmt.Errorf("invalid Z85 character %q", s[i+j])
			}
			v = v*85 + uint64(k)
		}
		if v > math.MaxUint32 {
			return nil, errors.New("invalid Z85 group")
		}
		out = binary.BigEndian.AppendUint32(out, uint32(v))
	}
	return out, nil
}

func uuEncode(b []byte) string {
	enc := func(v byte) byte {
		if v == 0 {
			return '`'
		}
		return v + 32
	}
	var out strings.Builder
	out.WriteString("begin 644 data\n")
	for i := 0; i < len(b); i += 45 {
		chunk := b[i:min(i+45, len(b))]
		out.WriteByte(enc(byte(len(chunk))))
		for j := 0; j < len(chunk); j += 3 {
			var g [3]byte
			copy(g[:], chunk[j:])
			out.WriteByte(enc(g[0] >> 2))
			out.WriteByte(enc((g[0]<<4 | g[1]>>4) & 63))
			out.WriteByte(enc((g[1]<<2 | g[2]>>6) & 63))
			out.WriteByte(enc(g[2] & 63))
		}
		out.WriteByte('\n')
	}
	out.WriteString("`\nend\n")
	return out.String()
}

func uuDecode(s string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(s, "\r", ""), "\n")
	started := false
	var out []byte
	dec := func(c byte) byte { return (c - 32) & 63 }
	for _, l := range lines {
		if !started {
			if strings.HasPrefix(l, "begin ") {
				started = true
			}
			continue
		}
		if l == "end" || l == "`" || l == "" {
			if l == "end" {
				return out, nil
			}
			continue
		}
		n := int(dec(l[0]))
		data := l[1:]
		var line []byte
		for j := 0; j+3 < len(data)+1 && len(line) < n; j += 4 {
			var c [4]byte
			for k := 0; k < 4; k++ {
				if j+k < len(data) {
					c[k] = dec(data[j+k])
				}
			}
			line = append(line, c[0]<<2|c[1]>>4, c[1]<<4|c[2]>>2, c[2]<<6|c[3])
		}
		if len(line) < n {
			return nil, errors.New("truncated uuencode line")
		}
		out = append(out, line[:n]...)
	}
	if !started {
		return nil, errors.New(`no "begin" line found`)
	}
	return nil, errors.New(`no "end" line found`)
}

func unicodeEscape(b []byte) string {
	var out strings.Builder
	for _, r := range string(b) {
		switch {
		case r < 0x80 && r >= 0x20 && r != '\\':
			out.WriteRune(r)
		case r <= 0xFFFF:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&out, `\u%04x`, u)
			}
		}
	}
	return out.String()
}

var uniEscRe = regexp.MustCompile(`\\u\{[0-9a-fA-F]{1,6}\}|\\U[0-9a-fA-F]{8}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[nrt\\"']`)

func unicodeUnescape(s string) ([]byte, error) {
	if !uniEscRe.MatchString(s) {
		return nil, errors.New("no escape sequences found")
	}
	var units []uint16
	var out strings.Builder
	flush := func() {
		if len(units) > 0 {
			out.WriteString(string(utf16.Decode(units)))
			units = nil
		}
	}
	last := 0
	for _, m := range uniEscRe.FindAllStringIndex(s, -1) {
		if m[0] > last {
			flush()
			out.WriteString(s[last:m[0]])
		}
		tok := s[m[0]:m[1]]
		switch {
		case strings.HasPrefix(tok, `\u{`):
			v, _ := strconv.ParseUint(tok[3:len(tok)-1], 16, 32)
			flush()
			out.WriteRune(rune(v))
		case strings.HasPrefix(tok, `\U`):
			v, _ := strconv.ParseUint(tok[2:], 16, 32)
			flush()
			out.WriteRune(rune(v))
		case strings.HasPrefix(tok, `\u`):
			v, _ := strconv.ParseUint(tok[2:], 16, 16)
			units = append(units, uint16(v))
		case strings.HasPrefix(tok, `\x`):
			v, _ := strconv.ParseUint(tok[2:], 16, 8)
			flush()
			out.WriteByte(byte(v))
		default:
			flush()
			out.WriteString(map[string]string{`\n`: "\n", `\r`: "\r", `\t`: "\t", `\\`: `\`, `\"`: `"`, `\'`: "'"}[tok])
		}
		last = m[1]
	}
	flush()
	out.WriteString(s[last:])
	return []byte(out.String()), nil
}

func htmlEncode(b []byte) string {
	var out strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '&':
			out.WriteString("&amp;")
		case r == '<':
			out.WriteString("&lt;")
		case r == '>':
			out.WriteString("&gt;")
		case r == '"':
			out.WriteString("&quot;")
		case r == '\'':
			out.WriteString("&#39;")
		case r > 126:
			fmt.Fprintf(&out, "&#x%X;", r)
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func b64Decode(s string, url bool) ([]byte, error) {
	t := stripSpace(s)
	if t == "" {
		return nil, errors.New("empty input")
	}
	encs := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding}
	if url {
		encs = []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding}
	}
	var last error
	for _, e := range encs {
		b, err := e.Strict().DecodeString(t)
		if err == nil {
			return b, nil
		}
		last = err
	}
	return nil, last
}

func b32Decode(s string, enc *base32.Encoding) ([]byte, error) {
	t := strings.ToUpper(stripSpace(s))
	if t == "" {
		return nil, errors.New("empty input")
	}
	if b, err := enc.DecodeString(t); err == nil {
		return b, nil
	}
	return enc.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(t, "="))
}

func init() {
	codecs = []*codec{
		{"hex", []string{"base16", "b16", "hexlower"}, "Hexadecimal (lowercase)",
			func(b []byte) (string, error) { return hex.EncodeToString(b), nil }, decodeHexLoose,
			regexp.MustCompile(`^(?:[0-9a-fA-F]{2})+$`), 0.30},
		{"hexup", []string{"hexupper", "upperhex"}, "Hexadecimal (UPPERCASE)",
			func(b []byte) (string, error) { return strings.ToUpper(hex.EncodeToString(b)), nil }, decodeHexLoose, nil, 0},
		{"hexspace", []string{"hexspaced", "hexdump"}, "Hex bytes separated by spaces",
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return fmt.Sprintf("%02x", c) }, " "), nil
			},
			decodeHexLoose, regexp.MustCompile(`^[0-9a-fA-F]{2}(?:[ :][0-9a-fA-F]{2})+$`), 0.38},
		{"hexesc", []string{"escape", `\x`}, `Escaped hex (\xde\xad)`,
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return fmt.Sprintf(`\x%02x`, c) }, ""), nil
			},
			decodeHexLoose, regexp.MustCompile(`^(?:\\[xX][0-9a-fA-F]{2})+$`), 0.45},
		{"carray", []string{"c", "array"}, "C/Python byte array (0xde, 0xad)",
			func(b []byte) (string, error) {
				return "{ " + joinBytes(b, func(c byte) string { return fmt.Sprintf("0x%02x", c) }, ", ") + " }", nil
			},
			decodeHexLoose, regexp.MustCompile(`^\{?\s*0[xX][0-9a-fA-F]{2}(?:\s*,\s*0[xX][0-9a-fA-F]{2})*\s*,?\s*\}?$`), 0.45},
		{"bin", []string{"binary", "base2", "b2"}, "Binary (8 bits per byte)",
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return fmt.Sprintf("%08b", c) }, " "), nil
			},
			func(s string) ([]byte, error) { return decodeTokens(s, 2, "01") },
			regexp.MustCompile(`^[01]{8}(?:\s*[01]{8})*$`), 0.45},
		{"oct", []string{"octal", "base8"}, "Octal byte values",
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return fmt.Sprintf("%03o", c) }, " "), nil
			},
			func(s string) ([]byte, error) { return decodeTokens(s, 8, "01234567") },
			regexp.MustCompile(`^[0-3]?[0-7]{1,2}(?:[\s,]+[0-3]?[0-7]{1,2})+$`), 0.12},
		{"dec", []string{"decimal", "bytes", "ascii"}, "Decimal byte values",
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return strconv.Itoa(int(c)) }, " "), nil
			},
			func(s string) ([]byte, error) { return decodeTokens(s, 10, "0123456789") },
			regexp.MustCompile(`^\d{1,3}(?:[\s,]+\d{1,3})+$`), 0.28},
		{"base32", []string{"b32"}, "Base32 (RFC 4648)",
			func(b []byte) (string, error) { return base32.StdEncoding.EncodeToString(b), nil },
			func(s string) ([]byte, error) { return b32Decode(s, base32.StdEncoding) },
			regexp.MustCompile(`^[A-Z2-7]+=*$`), 0.30},
		{"base32hex", []string{"b32hex"}, "Base32 extended hex alphabet",
			func(b []byte) (string, error) { return base32.HexEncoding.EncodeToString(b), nil },
			func(s string) ([]byte, error) { return b32Decode(s, base32.HexEncoding) },
			regexp.MustCompile(`^[0-9A-V]+=*$`), 0.05},
		{"base45", []string{"b45"}, "Base45 (RFC 9285, QR codes)",
			func(b []byte) (string, error) { return base45Encode(b), nil }, base45Decode,
			regexp.MustCompile(`^[0-9A-Z $%*+\-./:]+$`), 0.04},
		{"base58", []string{"b58", "bitcoin"}, "Base58 (Bitcoin alphabet)",
			func(b []byte) (string, error) { return bigAlphaEncode(b, b58Alphabet), nil },
			func(s string) ([]byte, error) { return bigAlphaDecode(s, b58Alphabet, "Base58") },
			regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]+$`), 0.10},
		{"base62", []string{"b62"}, "Base62 (0-9A-Za-z)",
			func(b []byte) (string, error) { return bigAlphaEncode(b, b62Alphabet), nil },
			func(s string) ([]byte, error) { return bigAlphaDecode(s, b62Alphabet, "Base62") },
			regexp.MustCompile(`^[0-9A-Za-z]+$`), 0.0},
		{"base64", []string{"b64"}, "Base64 (standard, padded)",
			func(b []byte) (string, error) { return base64.StdEncoding.EncodeToString(b), nil },
			func(s string) ([]byte, error) { return b64Decode(s, false) },
			regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`), 0.24},
		{"base64url", []string{"b64url", "urlsafe"}, "Base64 URL-safe",
			func(b []byte) (string, error) { return base64.URLEncoding.EncodeToString(b), nil },
			func(s string) ([]byte, error) { return b64Decode(s, true) },
			regexp.MustCompile(`^[A-Za-z0-9_-]+={0,2}$`), 0.20},
		{"base64raw", []string{"b64raw", "b64nopad"}, "Base64 without padding",
			func(b []byte) (string, error) { return base64.RawStdEncoding.EncodeToString(b), nil },
			func(s string) ([]byte, error) { return b64Decode(s, false) }, nil, 0},
		{"ascii85", []string{"a85", "base85", "b85"}, "Ascii85 (Adobe)",
			func(b []byte) (string, error) {
				buf := make([]byte, ascii85.MaxEncodedLen(len(b)))
				return "<~" + string(buf[:ascii85.Encode(buf, b)]) + "~>", nil
			},
			func(s string) ([]byte, error) {
				t := stripSpace(s)
				t = strings.TrimSuffix(strings.TrimPrefix(t, "<~"), "~>")
				if t == "" {
					return nil, errors.New("empty input")
				}
				dst := make([]byte, 4*len(t))
				n, _, err := ascii85.Decode(dst, []byte(t), true)
				if err != nil {
					return nil, err
				}
				return dst[:n], nil
			},
			regexp.MustCompile(`^(?:<~)?[!-uz\s]+(?:~>)?$`), 0.06},
		{"z85", []string{"zeromq"}, "Z85 (ZeroMQ, 4-byte blocks)", z85Encode, z85Decode,
			regexp.MustCompile(`^[0-9a-zA-Z.\-:+=^!/*?&<>()\[\]{}@%$#]+$`), 0.0},
		{"url", []string{"percent", "urlencode"}, "URL percent-encoding",
			func(b []byte) (string, error) { return url.QueryEscape(string(b)), nil },
			func(s string) ([]byte, error) {
				if !strings.ContainsAny(s, "%+") {
					return nil, errors.New("no percent escapes")
				}
				v, err := url.QueryUnescape(s)
				return []byte(v), err
			},
			regexp.MustCompile(`%[0-9a-fA-F]{2}`), 0.35},
		{"urlall", []string{"percentall"}, "URL-encode every byte (%XX)",
			func(b []byte) (string, error) {
				return joinBytes(b, func(c byte) string { return fmt.Sprintf("%%%02X", c) }, ""), nil
			},
			func(s string) ([]byte, error) { v, err := url.PathUnescape(s); return []byte(v), err }, nil, 0},
		{"html", []string{"entities", "htmlentities"}, "HTML entities",
			func(b []byte) (string, error) { return htmlEncode(b), nil },
			func(s string) ([]byte, error) {
				if !strings.Contains(s, "&") {
					return nil, errors.New("no entities")
				}
				return []byte(html.UnescapeString(s)), nil
			},
			regexp.MustCompile(`&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);`), 0.40},
		{"unicode", []string{"uni", "uescape", "js"}, `Unicode escapes (é)`,
			func(b []byte) (string, error) { return unicodeEscape(b), nil }, unicodeUnescape,
			regexp.MustCompile(`\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\U[0-9a-fA-F]{8}`), 0.45},
		{"qp", []string{"quotedprintable", "quoted-printable"}, "Quoted-printable (MIME)",
			func(b []byte) (string, error) {
				var buf bytes.Buffer
				w := quotedprintable.NewWriter(&buf)
				w.Write(b)
				w.Close()
				return buf.String(), nil
			},
			func(s string) ([]byte, error) {
				if !regexp.MustCompile(`=[0-9A-F]{2}|=\r?\n`).MatchString(s) {
					return nil, errors.New("no quoted-printable escapes")
				}
				return io.ReadAll(quotedprintable.NewReader(strings.NewReader(s)))
			},
			regexp.MustCompile(`=[0-9A-F]{2}`), 0.30},
		{"uu", []string{"uuencode", "uue"}, "uuencode",
			func(b []byte) (string, error) { return uuEncode(b), nil }, uuDecode,
			regexp.MustCompile(`(?m)^begin [0-7]{3} `), 0.50},
	}
}
