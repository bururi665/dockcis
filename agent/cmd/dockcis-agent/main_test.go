package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "dockcis-agent") {
		t.Fatalf("version: %d %q", code, out.String())
	}

	out.Reset()
	if code := run([]string{"rules"}, &out, &errOut); code != exitOK {
		t.Fatalf("rules: %d", code)
	}
	var list []map[string]any
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || len(list) == 0 {
		t.Fatalf("rules выдаёт некорректный JSON: %v", err)
	}

	if code := run([]string{"bogus"}, &out, &errOut); code != exitError {
		t.Fatalf("неизвестная команда: %d", code)
	}
	if code := run(nil, &out, &errOut); code != exitError {
		t.Fatalf("без аргументов: %d", code)
	}
}

func TestScanUnreachableDaemon(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"scan", "--host", "tcp://127.0.0.1:1", "--timeout", "2s"}, &out, &errOut)
	if code != exitError || !strings.Contains(errOut.String(), "демон Docker недоступен") {
		t.Fatalf("недоступный демон: код %d, stderr %q", code, errOut.String())
	}
}

func TestScanBadFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--unknown"}, &out, &errOut); code != exitError {
		t.Fatalf("неизвестный флаг: %d", code)
	}
}

func TestScanRejectsBadFailOn(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--fail-on", "hgih"}, &out, &errOut); code != exitError || !strings.Contains(errOut.String(), "--fail-on") {
		t.Fatalf("опечатка в --fail-on: %d %q", code, errOut.String())
	}
}
