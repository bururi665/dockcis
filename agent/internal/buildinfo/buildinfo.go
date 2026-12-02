// Package buildinfo хранит версию агента; при сборке её переопределяют
// флагом -ldflags "-X dockcis/agent/internal/buildinfo.Version=...".
package buildinfo

// Version — версия агента.
var Version = "1.0.0"
