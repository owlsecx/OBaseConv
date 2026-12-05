package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OBaseConv"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Base Converter & Encoding Lab"
	appModules = "Numbers │ Radix │ Encode │ Decode │ Detect │ Unwrap │ Recipe"
	bannerWord = "OBASECONV"
)

type Config struct {
	HexUpper   bool   `json:"hex_upper"`
	BinGroup   int    `json:"binary_group"`
	Preview    int    `json:"preview_chars"`
	NotWidth   int    `json:"not_width_bits"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{HexUpper: true, BinGroup: 4, Preview: 64, NotWidth: 32,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	if c.BinGroup != 0 && c.BinGroup != 4 && c.BinGroup != 8 {
		c.BinGroup = 4
	}
	if c.Preview < 16 || c.Preview > 4096 {
		c.Preview = 64
	}
	switch c.NotWidth {
	case 8, 16, 32, 64, 128, 256:
	default:
		c.NotWidth = 32
	}
}

func toolSettings() []setting {
	return []setting{
		{"Hex letters", func() string {
			if CFG.HexUpper {
				return "UPPERCASE"
			}
			return "lowercase"
		}, func() { CFG.HexUpper = !CFG.HexUpper }},
		{"Binary digit grouping", func() string {
			if CFG.BinGroup == 0 {
				return "none"
			}
			return strconv.Itoa(CFG.BinGroup)
		}, func() {
			CFG.BinGroup = map[int]int{0: 4, 4: 8, 8: 0}[CFG.BinGroup]
		}},
		{"Preview length (chars)", func() string { return strconv.Itoa(CFG.Preview) }, func() {
			CFG.Preview = askInt("Preview length", CFG.Preview, 16, 4096)
		}},
		{"Bit width for NOT (~)", func() string { return strconv.Itoa(CFG.NotWidth) }, func() {
			CFG.NotWidth = askInt("Bit width (8/16/32/64/128/256)", CFG.NotWidth, 8, 256)
		}},
	}
}
