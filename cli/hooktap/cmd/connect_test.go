package cmd

import (
	"strings"
	"testing"
)

func TestSanitizeTerminalBlocksANSIAndOSCSequences(t *testing.T) {
	in := "/hook/\x1b]52;c;cHduZWQ=\x07\x1b[31mred\r\n\x00\x7f\u009b2J"
	got := sanitizeTerminal(in)
	if strings.ContainsAny(got, "\x1b\x07\r\n\x00\x7f") || strings.ContainsRune(got, '\u009b') {
		t.Fatalf("M5: control characters leaked through sanitizeTerminal: %q", got)
	}
	if !strings.Contains(got, `\x1b`) || !strings.Contains(got, `\x07`) {
		t.Fatalf("expected escaped hex representations, got %q", got)
	}
	if sanitizeTerminal("/webhook/stripe?a=1&b=2") != "/webhook/stripe?a=1&b=2" {
		t.Fatalf("printable ASCII should pass through unchanged")
	}
}
