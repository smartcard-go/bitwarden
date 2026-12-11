package syslock

import (
	"bufio"
	"bytes"
	"strings"
)

// parseDarwinScreenLocked inspects `ioreg -n Root -d1` output and returns true if
// CGSSessionScreenIsLocked is reported as Yes or 1.
func parseDarwinScreenLocked(output []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, "CGSSessionScreenIsLocked") {
			continue
		}
		_, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(val), `"`))
		if trimmed == "yes" || trimmed == "1" || trimmed == "true" {
			return true
		}
	}
	return false
}
