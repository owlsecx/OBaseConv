// OBaseConv — base converter, encoder/decoder, auto-detect and recipe lab.
//
// Converts numbers between bases, encodes/decodes across many codecs (base64,
// base58, hex, …), auto-detects an unknown blob's encoding, unwraps layered
// encodings and runs multi-step recipes (base64-decode → gunzip → XOR → …).
// Offline and self-contained.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
