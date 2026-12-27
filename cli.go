package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OBaseConv [ACTION] [OPTIONS] [VALUE]      (no arguments = interactive menu)")
	u.P("VALUE may also come from --file or standard input.")
	u.H("Actions")
	u.F("--num VALUE", "Number in every base (with --from BASE)")
	u.F("--radix VALUE --to BASE", "Convert between bases 2–62 (with --from)")
	u.F("--encode FORMAT|all", "Encode the input")
	u.F("--decode FORMAT|auto", "Decode the input")
	u.F("--detect", "Rank possible encodings of the input")
	u.F("--unwrap", "Peel nested encodings")
	u.F("--chain RECIPE", "Run a recipe, e.g. 'b64d,gunzip'")
	u.F("--bytes INT", "Integer → bytes (with --width N)")
	u.F("--ints HEX", "Hex bytes → integers / floats")
	u.F("--float NUMBER", "Float → IEEE-754 bits")
	u.F("--chars TEXT", "Unicode code points of TEXT")
	u.F("--calc 'A op B'", "Big-integer bitwise / arithmetic")
	u.F("--list", "List every encoding format")
	u.F("--batch FILE", "Auto-detect & decode every line of a file into a table")
	u.H("Options")
	u.F("--from BASE", "Input base (default auto)")
	u.F("--to BASE", "Output base for --radix")
	u.F("--width N", "Byte width for --bytes (1–16)")
	u.F("--file PATH", "Read input from a file")
	u.F("--hex", "Input VALUE is hex bytes, not text")
	u.F("--out PATH", "Write the raw output bytes to a file")
	u.F("--raw", "Print only the output (for pipes)")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Also save the report (.json → JSON)")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.H("Examples")
	for _, e := range []string{
		"OBaseConv --num -1 --json",
		"OBaseConv --radix 255 --to 2",
		"echo -n 'secret' | OBaseConv --encode base58 --raw",
		"OBaseConv --decode auto 'NBSWY3DP'",
		"OBaseConv --chain 'b64e,hexe,b64e' 'owl' --raw | OBaseConv --unwrap",
		"OBaseConv --decode base64 --file blob.b64 --out blob.bin",
	} {
		u.E(e)
	}
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		num, radix, encode, decode, chain, toBytes, ints, float, chars, calc string
		fromS, toS, file, out, saveFile                                      string
		batch                                                                string
		detectF, unwrapF, list, hexIn, raw, jsonOut, noCol, version, help    bool
		width                                                                int
	)
	fs.StringVar(&batch, "batch", "", "")
	fs.StringVar(&num, "num", "", "")
	fs.StringVar(&radix, "radix", "", "")
	fs.StringVar(&encode, "encode", "", "")
	fs.StringVar(&decode, "decode", "", "")
	fs.BoolVar(&detectF, "detect", false, "")
	fs.BoolVar(&unwrapF, "unwrap", false, "")
	fs.StringVar(&chain, "chain", "", "")
	fs.StringVar(&toBytes, "bytes", "", "")
	fs.StringVar(&ints, "ints", "", "")
	fs.StringVar(&float, "float", "", "")
	fs.StringVar(&chars, "chars", "", "")
	fs.StringVar(&calc, "calc", "", "")
	fs.BoolVar(&list, "list", false, "")
	fs.StringVar(&fromS, "from", "auto", "")
	fs.StringVar(&toS, "to", "", "")
	fs.IntVar(&width, "width", 0, "")
	fs.StringVar(&file, "file", "", "")
	fs.BoolVar(&hexIn, "hex", false, "")
	fs.StringVar(&out, "out", "", "")
	fs.BoolVar(&raw, "raw", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut || raw {
		noColor = true
	}
	switch {
	case help:
		cliUsage()
		return 0
	case version:
		fmt.Println(appName, appVersion)
		return 0
	case list:
		var rows [][]string
		for _, c := range codecs {
			rows = append(rows, []string{c.name, strings.Join(c.aliases, ", "), c.desc})
		}
		table([]string{"Format", "Aliases", "Description"}, rows, []string{cGreen, cDim, cWhite})
		return 0
	case batch != "":
		return runBatchDecode(batch)
	}
	from, err := parseBase(fromS)
	if err != nil {
		return cliFail(err.Error())
	}

	// input: positional VALUE, --file, or stdin
	getInput := func() ([]byte, string, error) {
		if file != "" {
			b, err := os.ReadFile(cleanPath(file))
			return b, file, err
		}
		if len(pos) > 0 {
			v := strings.Join(pos, " ")
			if hexIn {
				b, err := decodeHexLoose(v)
				return b, "hex input", err
			}
			return []byte(v), "argument", nil
		}
		if !isTTY(os.Stdin) {
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 512<<20))
			if hexIn {
				b, err = decodeHexLoose(string(b))
			}
			return b, "stdin", err
		}
		return nil, "", errors.New("no input: pass a VALUE, --file PATH, or pipe data on stdin")
	}
	textInput := func() (string, error) {
		b, _, err := getInput()
		return strings.TrimRight(string(b), "\r\n"), err
	}

	var r *Report
	var outBytes []byte
	var outText string
	switch {
	case num != "":
		r, err = runNumber(num, from, 0)
	case radix != "":
		to, e := parseBase(toS)
		if e != nil || to < 2 {
			return cliFail("--radix needs --to BASE (2–62)")
		}
		r, err = runRadix(radix, from, to)
	case encode != "":
		var data []byte
		var label string
		data, label, err = getInput()
		if err == nil {
			if strings.EqualFold(encode, "all") {
				r = runEncodeAll(data, label)
			} else {
				r, outText, err = runEncode(data, label, encode)
			}
		}
	case decode != "":
		var in string
		in, err = textInput()
		if err == nil {
			format := decode
			if strings.EqualFold(format, "auto") {
				cands := detect(in)
				if len(cands) == 0 {
					err = errors.New("auto-detect found no matching format")
					break
				}
				format = cands[0].c.name
			}
			r, outBytes, err = runDecode(in, format)
		}
	case detectF:
		var in string
		in, err = textInput()
		if err == nil {
			r, err = runDetect(in)
		}
	case unwrapF:
		var in string
		in, err = textInput()
		if err == nil {
			r, outBytes, err = runUnwrap(in)
		}
	case chain != "":
		var data []byte
		var label string
		data, label, err = getInput()
		if err == nil {
			r, outBytes, err = runRecipe(data, label, chain)
		}
	case toBytes != "":
		r, err = runIntToBytes(toBytes, width)
	case ints != "":
		r, err = runBytesToInts(ints)
	case float != "":
		r, err = runFloat(float)
	case chars != "":
		r, err = runChars(chars)
	case calc != "":
		r, err = runCalc(calc)
	default:
		return cliFail("no action selected")
	}
	if err != nil {
		return cliFinish(nil, err, jsonOut, "")
	}
	if outText != "" && outBytes == nil {
		outBytes = []byte(outText)
	}
	if out != "" {
		data := outBytes
		if data == nil {
			data = []byte(r.Copy)
		}
		if err := os.WriteFile(cleanPath(out), data, 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		if !jsonOut && !raw {
			okMsg(fmt.Sprintf("Wrote %s bytes → %s", groupDigits(int64(len(data))), out))
		}
	}
	if raw {
		switch {
		case outBytes != nil:
			os.Stdout.Write(outBytes)
			if isTTY(os.Stdout) {
				fmt.Println()
			}
		default:
			fmt.Println(r.Copy)
		}
		logResult(r.Test, r.Target, r.Summary())
		return 0
	}
	return cliFinish(r, nil, jsonOut, saveFile)
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
