package main

// batch.go — bulk auto-decode. Reads a file of one blob per line, auto-detects
// the most likely encoding of each and prints a table of the decoded results.
// Offline only.

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// runBatchDecode auto-detects and decodes every non-empty line of path.
func runBatchDecode(path string) int {
	f, err := os.Open(cleanPath(path))
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	defer f.Close()
	fmt.Println()
	fmt.Println("  " + color(appName+" — Batch auto-decode", cCyan+cBold))
	fmt.Println()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4*1024*1024), 4*1024*1024)
	rows := [][]string{}
	n, okN := 0, 0
	for sc.Scan() {
		in := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(in) == "" {
			continue
		}
		n++
		cands := detect(in)
		if len(cands) == 0 {
			rows = append(rows, []string{trunc(in, 26), "—", "—", color("no match", cDim)})
			continue
		}
		b := cands[0]
		rows = append(rows, []string{
			trunc(in, 26), b.c.name,
			strconv.Itoa(int(confidence(b.score))) + "%",
			trunc(previewBytes(b.out, 40), 40),
		})
		okN++
	}
	if err := sc.Err(); err != nil {
		errMsg(err.Error())
		return 2
	}
	if n == 0 {
		warnMsg("No input lines in " + path)
		return 0
	}
	table([]string{"INPUT", "FORMAT", "CONF", "DECODED"}, rows, []string{cWhite, cGreen, cYellow, cCyan})
	fmt.Println()
	okMsg(fmt.Sprintf("Auto-decoded %d of %d line(s).", okN, n))
	return 0
}
