package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type recipeOp struct {
	name string
	fn   func([]byte) ([]byte, error)
}

func rot(b []byte, n int, rot47 bool) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		switch {
		case rot47 && c >= 33 && c <= 126:
			out[i] = byte(33 + (int(c)-33+n)%94)
		case !rot47 && c >= 'a' && c <= 'z':
			out[i] = byte('a' + (int(c-'a')+n)%26)
		case !rot47 && c >= 'A' && c <= 'Z':
			out[i] = byte('A' + (int(c-'A')+n)%26)
		default:
			out[i] = c
		}
	}
	return out
}

func parseKey(s string) ([]byte, error) {
	if strings.HasPrefix(strings.ToLower(s), "0x") || strings.HasPrefix(strings.ToLower(s), "hex:") {
		return decodeHexLoose(strings.TrimPrefix(strings.TrimPrefix(s, "hex:"), "HEX:"))
	}
	if s == "" {
		return nil, errors.New("empty key")
	}
	return []byte(s), nil
}

func parseRecipe(spec string) ([]recipeOp, error) {
	var ops []recipeOp
	for _, raw := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == '|' || r == '>' }) {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		low := strings.ToLower(tok)
		arg := ""
		if i := strings.Index(tok, ":"); i > 0 {
			low, arg = strings.ToLower(tok[:i]), tok[i+1:]
		}
		var op recipeOp
		op.name = tok
		switch low {
		case "reverse":
			op.fn = func(b []byte) ([]byte, error) {
				out := []rune(string(b))
				for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
					out[i], out[j] = out[j], out[i]
				}
				return []byte(string(out)), nil
			}
		case "upper":
			op.fn = func(b []byte) ([]byte, error) { return bytes.ToUpper(b), nil }
		case "lower":
			op.fn = func(b []byte) ([]byte, error) { return bytes.ToLower(b), nil }
		case "trim":
			op.fn = func(b []byte) ([]byte, error) { return bytes.TrimSpace(b), nil }
		case "rot13":
			op.fn = func(b []byte) ([]byte, error) { return rot(b, 13, false), nil }
		case "rot47":
			op.fn = func(b []byte) ([]byte, error) { return rot(b, 47, true), nil }
		case "rot":
			n, err := strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("rot needs a number, e.g. rot:5")
			}
			n = ((n % 26) + 26) % 26
			op.fn = func(b []byte) ([]byte, error) { return rot(b, n, false), nil }
		case "xor":
			key, err := parseKey(arg)
			if err != nil {
				return nil, fmt.Errorf("xor needs a key, e.g. xor:secret or xor:0x41")
			}
			op.fn = func(b []byte) ([]byte, error) {
				out := make([]byte, len(b))
				for i := range b {
					out[i] = b[i] ^ key[i%len(key)]
				}
				return out, nil
			}
		case "gzip":
			op.fn = func(b []byte) ([]byte, error) {
				var buf bytes.Buffer
				w := gzip.NewWriter(&buf)
				w.Write(b)
				w.Close()
				return buf.Bytes(), nil
			}
		case "gunzip":
			op.fn = func(b []byte) ([]byte, error) {
				r, err := gzip.NewReader(bytes.NewReader(b))
				if err != nil {
					return nil, err
				}
				return io.ReadAll(io.LimitReader(r, 512<<20))
			}
		case "zlib":
			op.fn = func(b []byte) ([]byte, error) {
				var buf bytes.Buffer
				w := zlib.NewWriter(&buf)
				w.Write(b)
				w.Close()
				return buf.Bytes(), nil
			}
		case "unzlib", "inflate":
			op.fn = func(b []byte) ([]byte, error) {
				r, err := zlib.NewReader(bytes.NewReader(b))
				if err != nil {
					return nil, err
				}
				return io.ReadAll(io.LimitReader(r, 512<<20))
			}
		case "md5", "sha1", "sha256":
			op.fn = func(b []byte) ([]byte, error) {
				switch low {
				case "md5":
					s := md5.Sum(b)
					return []byte(hex.EncodeToString(s[:])), nil
				case "sha1":
					s := sha1.Sum(b)
					return []byte(hex.EncodeToString(s[:])), nil
				}
				s := sha256.Sum256(b)
				return []byte(hex.EncodeToString(s[:])), nil
			}
		default:
			name, mode := low, ""
			for _, suf := range []string{"-decode", "-encode", "_decode", "_encode", "decode", "encode"} {
				if strings.HasSuffix(name, suf) {
					name, mode = strings.TrimSuffix(name, suf), string(suf[len(suf)-6])
					break
				}
			}
			if mode == "" && len(name) > 1 && (strings.HasSuffix(name, "d") || strings.HasSuffix(name, "e")) && findCodec(name) == nil {
				mode = name[len(name)-1:]
				name = name[:len(name)-1]
			}
			c := findCodec(strings.TrimRight(name, "-_"))
			if c == nil || mode == "" {
				return nil, fmt.Errorf("unknown recipe step %q", tok)
			}
			if mode == "d" {
				op.fn = func(b []byte) ([]byte, error) { return c.dec(string(b)) }
				op.name = c.name + "-decode"
			} else {
				op.fn = func(b []byte) ([]byte, error) {
					s, err := c.enc(b)
					return []byte(s), err
				}
				op.name = c.name + "-encode"
			}
		}
		ops = append(ops, op)
	}
	if len(ops) == 0 {
		return nil, errors.New("empty recipe")
	}
	return ops, nil
}

func runRecipe(data []byte, label, spec string) (*Report, []byte, error) {
	ops, err := parseRecipe(spec)
	if err != nil {
		return nil, nil, err
	}
	r := newReport("Recipe", label)
	cur := data
	var rows [][]string
	for i, op := range ops {
		out, err := op.fn(cur)
		if err != nil {
			return nil, nil, fmt.Errorf("step %d (%s) failed: %v", i+1, op.name, err)
		}
		cur = out
		rows = append(rows, []string{strconv.Itoa(i + 1), op.name, groupDigits(int64(len(cur))), previewBytes(cur, CFG.Preview)})
	}
	names := make([]string, len(ops))
	for i, op := range ops {
		names[i] = op.name
	}
	r.AddHL("Steps", strings.Join(names, " → "))
	r.SetTable([]string{"Step", "Operation", "Bytes", "Result"}, rows)
	describeBytes(r, cur)
	return r, cur, nil
}
