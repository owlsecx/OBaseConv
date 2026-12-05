package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// readData asks for input bytes: text, hex or a file.
func readData() ([]byte, string) {
	section("Input")
	ch := menuChoice([][2]string{{"1", "Type / paste text"}, {"2", "Hex bytes (de ad be ef)"}, {"3", "Load from file"}}, "Input source")
	switch ch {
	case "2":
		for {
			b, err := decodeHexLoose(askRequired("Hex bytes"))
			if err == nil {
				return b, "hex input"
			}
			errMsg(err.Error())
		}
	case "3":
		for {
			p := askFile("File path")
			st, _ := os.Stat(p)
			if st.Size() > 256<<20 {
				errMsg("File is larger than 256 MiB.")
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				errMsg(err.Error())
				continue
			}
			okMsg(fmt.Sprintf("Loaded %s bytes from %s", groupDigits(int64(len(b))), color(filepath.Base(p), cCyan)))
			return b, p
		}
	}
	s := askMultiline("Type/paste text")
	return []byte(s), "text input"
}

func moduleNumber(ctx context.Context) {
	printHeader("Number → All Bases")
	hintMsg("Accepts 255, -42, 0xFF, 0b1010, 0o777, 1_000_000, FFh, or any base 2–62.")
	section("Input")
	val := askRequired("Number")
	var base int
	for {
		b, err := parseBase(askDefault("Input base (auto/bin/oct/dec/hex/2-62)", "auto"))
		if err == nil {
			base = b
			break
		}
		errMsg(err.Error())
	}
	extra, _ := parseBase(askDefault("Also show base (2-62, Enter to skip)", "-"))
	r, err := runNumber(val, base, extra)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleRadix(ctx context.Context) {
	printHeader("Radix Convert — base N → base M")
	section("Input")
	val := askRequired("Value")
	from, to := -1, -1
	for from < 0 {
		b, err := parseBase(askDefault("From base", "auto"))
		if err != nil {
			errMsg(err.Error())
			continue
		}
		from = b
	}
	for to < 2 {
		b, err := parseBase(askDefault("To base (2-62)", "16"))
		if err != nil || b < 2 {
			errMsg("Target base must be 2–62.")
			continue
		}
		to = b
	}
	r, err := runRadix(val, from, to)
	if handleErr(err) {
		finishReport(r)
	}
}

func codecMenu(prompt string, includeAuto bool) *codec {
	section("Format")
	var opts [][2]string
	if includeAuto {
		opts = append(opts, [2]string{"0", "Auto-detect"})
	}
	for i, c := range codecs {
		opts = append(opts, [2]string{strconv.Itoa(i + 1), padRight(c.name, 11) + color(c.desc, cDim)})
	}
	if !includeAuto {
		opts = append([][2]string{{"0", "All formats"}}, opts...)
	}
	ch := menuChoice(opts, prompt)
	if ch == "0" {
		return nil
	}
	i, _ := strconv.Atoi(ch)
	return codecs[i-1]
}

func moduleEncode(ctx context.Context) {
	printHeader("Encode — bytes/text into any format")
	data, label := readData()
	c := codecMenu("Choose format", false)
	if c == nil {
		finishReport(runEncodeAll(data, label))
		return
	}
	r, _, err := runEncode(data, label, c.name)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleDecode(ctx context.Context) {
	printHeader("Decode — any format back to bytes")
	section("Input")
	in := askMultiline("Paste the encoded data")
	c := codecMenu("Choose format", true)
	var r *Report
	var out []byte
	var err error
	if c == nil {
		cands := detect(in)
		if len(cands) == 0 {
			handleErr(errors.New("auto-detect found no matching format"))
			return
		}
		infoMsg(fmt.Sprintf("Detected %s (%.0f%% confidence)", cands[0].c.name, confidence(cands[0].score)))
		r, out, err = runDecode(in, cands[0].c.name)
	} else {
		r, out, err = runDecode(in, c.name)
	}
	if !handleErr(err) {
		return
	}
	finishReport(r)
	offerSaveBytes(out, "decoded.bin")
}

func offerSaveBytes(b []byte, name string) {
	if len(b) == 0 || (printableRatio(b) >= 0.95 && utf8.Valid(b)) {
		return
	}
	if askYN("Save the raw decoded bytes to a binary file?", false) {
		saveToLocation(b, name)
	}
}

func moduleDetect(ctx context.Context) {
	printHeader("Auto-Detect — what encoding is this?")
	section("Input")
	in := askMultiline("Paste unknown data")
	r, err := runDetect(in)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleUnwrap(ctx context.Context) {
	printHeader("Unwrap — peel nested encodings")
	hintMsg("Example: base64 of hex of base32 … is decoded layer by layer.")
	section("Input")
	in := askMultiline("Paste encoded data")
	r, out, err := runUnwrap(in)
	if !handleErr(err) {
		return
	}
	finishReport(r)
	offerSaveBytes(out, "unwrapped.bin")
}

func moduleRecipe(ctx context.Context) {
	printHeader("Recipe — chain operations")
	section("Available steps")
	var names []string
	for _, c := range codecs {
		names = append(names, c.name)
	}
	hintMsg("<format>-encode / <format>-decode  (short: b64e, b64d, hexe, hexd, b32d, urld …)")
	hintMsg("formats: " + strings.Join(names, ", "))
	hintMsg("also: gzip, gunzip, zlib, unzlib, rot13, rot47, rot:N, xor:KEY, xor:0x41,")
	hintMsg("      reverse, upper, lower, trim, md5, sha1, sha256")
	hintMsg("example: b64d,gunzip   ·   hexd,xor:0x20,rot13   ·   b64e,b64e")
	data, label := readData()
	section("Recipe")
	for {
		spec := askRequired("Steps (comma separated)")
		r, out, err := runRecipe(data, label, spec)
		if err != nil {
			errMsg(err.Error())
			continue
		}
		finishReport(r)
		offerSaveBytes(out, "recipe_output.bin")
		return
	}
}

func moduleBytes(ctx context.Context) {
	printHeader("Bytes & Floats — endianness and IEEE-754")
	section("Mode")
	ch := menuChoice([][2]string{
		{"1", "Integer → bytes (big / little endian)"},
		{"2", "Hex bytes → integers, floats, IPv4, time"},
		{"3", "Float → IEEE-754 bits"},
	}, "Choose")
	section("Input")
	var r *Report
	var err error
	switch ch {
	case "1":
		v := askRequired("Integer (e.g. 305419896, -1, 0xDEADBEEF)")
		w := askInt("Width in bytes (0 = all that fit)", 0, 0, 16)
		r, err = runIntToBytes(v, w)
	case "2":
		r, err = runBytesToInts(askRequired("Hex bytes (e.g. 78 56 34 12)"))
	default:
		r, err = runFloat(askRequired("Float (e.g. 3.14159, -0.5, 1e-9)"))
	}
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleChars(ctx context.Context) {
	printHeader("Unicode Inspector — code points & bytes")
	section("Input")
	r, err := runChars(askRaw("Text"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleFiles(ctx context.Context) {
	printHeader("File Encode / Decode")
	section("Mode")
	ch := menuChoice([][2]string{{"1", "Encode a file → text file"}, {"2", "Decode a text file → binary file"}}, "Choose")
	section("Input")
	p := askFile("File path")
	data, err := os.ReadFile(p)
	if !handleErr(err) {
		return
	}
	if ch == "1" {
		c := codecMenu("Output format", true)
		if c == nil {
			c = findCodec("base64")
		}
		r, out, err := runEncode(data, p, c.name)
		if !handleErr(err) {
			return
		}
		r.Body = trunc(out, 2000)
		r.SkipPrint = true
		r.Print()
		saveToLocation([]byte(out), filepath.Base(p)+"."+c.name+".txt")
		logResult(r.Test, p, r.Summary())
		return
	}
	c := codecMenu("Input format", true)
	format := ""
	if c == nil {
		cands := detect(string(data))
		if len(cands) == 0 {
			handleErr(errors.New("auto-detect found no matching format"))
			return
		}
		format = cands[0].c.name
		infoMsg("Detected " + format)
	} else {
		format = c.name
	}
	r, out, err := runDecode(string(data), format)
	if !handleErr(err) {
		return
	}
	r.Print()
	name := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)) + ".decoded"
	saveToLocation(out, name)
	logResult(r.Test, p, r.Summary())
}

func moduleCalc(ctx context.Context) {
	printHeader("Bitwise Calculator")
	hintMsg("Examples: 0xFF & 0b1010 · 1 << 32 · 0xDEAD ^ 0xBEEF · ~0x0F · 2 ** 128")
	section("Input")
	for {
		r, err := runCalc(askRequired("Expression"))
		if err != nil {
			errMsg(err.Error())
			continue
		}
		finishReport(r)
		return
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Number → All Bases", "Bin, oct, dec, hex, 32/36/62, two's complement", moduleNumber},
		{"2", cGreen, "Radix Convert", "Any base 2–62 to any base", moduleRadix},
		{"3", cCyan, "Encode", "24 formats: hex, Base32/45/58/62/64, A85, URL…", moduleEncode},
		{"4", cCyan, "Decode", "Any format back to text / bytes", moduleDecode},
		{"5", cCyan, "Auto-Detect", "Rank every decoder by confidence", moduleDetect},
		{"6", cCyan, "Unwrap Layers", "Peel nested encodings automatically", moduleUnwrap},
		{"7", cMagenta, "Recipe Chain", "b64d,gunzip,xor:key,rot13 …", moduleRecipe},
		{"8", cMagenta, "Bytes & Floats", "Endianness, int widths, IEEE-754", moduleBytes},
		{"9", cMagenta, "Unicode Inspector", "Code points, UTF-8 / UTF-16 bytes", moduleChars},
		{"A", cOrange, "File Encode/Decode", "Encode or decode whole files", moduleFiles},
		{"B", cOrange, "Bitwise Calculator", "& | ^ << >> ~ on big integers", moduleCalc},
		{"S", cYellow, "Settings", "Configure OBaseConv", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("INPUT FORMATS")
	h.Rows("Numbers : 255 · -42 · 0xFF · 0b1010 · 0o17 · FFh · 1_000_000",
		"Bases   : auto, bin, oct, dec, hex or any number 2–62",
		"Data    : text, hex bytes (de ad be ef / 0xde,0xad / \\xde) or a file",
		"Recipe  : b64d,gunzip · hexd,xor:0x20 · base32-decode,rot13")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBaseConv --help",
		"OBaseConv --num 0xDEADBEEF",
		"OBaseConv --radix zz --from 36 --to 2",
		"OBaseConv --encode base64 'hello'      echo hi | OBaseConv --encode all",
		"OBaseConv --decode auto 'aGVsbG8='     OBaseConv --detect '68656c6c6f'",
		"OBaseConv --unwrap 'NjE2MjYz'          OBaseConv --chain 'b64d,hexd' X",
		"OBaseConv --float 3.14     OBaseConv --bytes 0x12345678 --width 4",
		"OBaseConv --calc '0xFF ^ 0x0F'         OBaseConv --list",
		"OBaseConv --decode b64 --file in.txt --out out.bin --raw")
	h.End()
}
