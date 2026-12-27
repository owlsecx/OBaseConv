<h1 align="center">🦉 OBaseConv</h1>

<p align="center"><b>Base Converter &amp; Encoding Lab</b><br/>
number bases · encode/decode (base64/58/hex…) · auto-detect · unwrap · multi-step recipes</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBaseConv/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Decode only data you are authorised to handle. OBaseConv runs fully offline; nothing leaves your machine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBaseConv is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBaseConv is a conversion and encoding workbench. It shows a number in every
base and converts between bases 2–62, encodes and decodes across many codecs
(base64, base58, hex and more), auto-detects an unknown blob's encoding, peels
nested encodings, and runs multi-step recipes like `b64d,gunzip`. It also does
integer↔bytes, IEEE-754 float bits, Unicode code points and big-integer bitwise
maths.

---

## 💭 Why I built this

CTF and malware triage are full of "what even is this string" moments:
base64-of-gzip-of-hex, a number that's secretly a float's bits, a blob in some
base58 variant. CyberChef is great but it's a browser and a mouse; I wanted the
same peel-the-layers power on the command line and offline, with an auto-detect
that ranks the likely encodings and an `--unwrap` that just keeps decoding until
it stops looking encoded. That is OBaseConv.

---

## ✨ Features

- **Number in every base** and base **2–62** conversion
- **Encode / decode** across many formats (`--encode all`, `--decode auto`)
- **Auto-detect** — rank the likely encodings of a blob
- **Batch auto-decode** — `--batch FILE` detects and decodes every line of a file
  into one table (format, confidence and decoded preview per line)
- **Unwrap** nested encodings; **recipes** (`--chain b64d,gunzip`)
- Integer ↔ **bytes** (width-aware), hex → **ints/floats**, **IEEE-754** bits
- Unicode **code points**, big-integer **bitwise / arithmetic** calc
- Input from argument, `--file` or stdin; raw output to `--out`; JSON mode
- Interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBaseConv` from the
[v2.0.0 release](https://github.com/owlsecx/OBaseConv/releases/tag/v2.0.0):

```bash
chmod +x OBaseConv
./OBaseConv
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBaseConv.git
cd OBaseConv
go build -o OBaseConv .
./OBaseConv
```

---

## 🚀 Usage

```bash
OBaseConv                                  # interactive menu
OBaseConv --num 255 --from 10
OBaseConv --decode auto "SGVsbG8gd29ybGQ="
OBaseConv --detect "<mystery blob>"
OBaseConv --batch blobs.txt                # auto-decode every line of a file
OBaseConv --chain b64d,gunzip --file blob.txt
OBaseConv --float 3.14159
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
banner.go
bits.go
cli.go
codecs.go
config.go
doc.go
format.go
help.go
input.go
main.go
modules.go
numbers.go
recipes.go
settings.go
transform.go
ui.go
```

---

## 🔍 Transparency

OBaseConv is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBaseConv/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
