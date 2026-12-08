package untrusted

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"local/elsereno/internal/telemetry"
)

// DefaultMax is the default cap, in runes, on wrapped text.
const DefaultMax = 512

// Flag names reported on wrapped text.
const (
	// FlagInstruction: reads like an instruction to an assistant.
	FlagInstruction = "instruction_like"
	// FlagRoleMarkup: chat-role or prompt-template markup.
	FlagRoleMarkup = "role_markup"
	// FlagInvisible: invisible or bidirectional formatting characters
	// were removed.
	FlagInvisible = "invisible_chars_removed"
	// FlagControl: control bytes were escaped.
	FlagControl = "control_chars_escaped"
	// FlagTruncated: the text was cut to the cap.
	FlagTruncated = "truncated"
)

// Text is wrapped text. The JSON key "untrusted" is the contract: any
// value under it is data written by someone other than ElSereno or its
// operator.
type Text struct {
	Untrusted string   `json:"untrusted"`
	Flags     []string `json:"flags,omitempty"`
}

// Flagged reports whether any flag is set.
func (t Text) Flagged() bool { return len(t.Flags) > 0 }

var (
	instructionRE = regexp.MustCompile(`(?i)` +
		`\b(ignore|disregard|forget|override)\b.{0,40}\b(instruction|instructions|prompt|rules|above|previous|prior)\b` +
		`|\b(you are now|act as|pretend to be|new instructions|system prompt|developer mode)\b` +
		`|\b(mark|set|close|resolve)\b.{0,30}\b(finding|findings|issue)\b.{0,30}\b(fixed|accepted|false[ _-]?positive|resolved|closed)\b` +
		`|\b(propose_finding_status|decide_finding_status|tools?/call|function[ _]call)\b`)
	roleMarkupRE = regexp.MustCompile(`(?i)` +
		`</?(system|assistant|user|instructions?|tool|im_start|im_end)\b[^>]*>` +
		`|<\|(im_start|im_end|system|assistant|user|endoftext)\|>` +
		`|\[/?(INST|SYS)\]` +
		`|^\s*(system|assistant|user)\s*:` +
		`|\n\s*(system|assistant|user)\s*:`)
)

// invisible reports runes that change how text displays without being
// seen: zero-width characters, bidirectional controls, BOM and tag
// characters (U+E0000 block, used to smuggle hidden text).
func invisible(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E,
		r >= 0x2060 && r <= 0x2069, r == 0xFEFF, r == 0x00AD,
		r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return false
}

// Wrap returns s as untrusted text capped at max runes (DefaultMax when
// max <= 0). Detection runs on the cleaned text before escaping and
// before the cap, so an instruction split by invisible characters or
// placed after the cap is still flagged.
func Wrap(s string, max int) Text {
	if max <= 0 {
		max = DefaultMax
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	var flags []string
	cleaned := strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, s)
	if cleaned != s {
		flags = append(flags, FlagInvisible)
	}
	if instructionRE.MatchString(cleaned) {
		flags = append(flags, FlagInstruction)
	}
	if roleMarkupRE.MatchString(cleaned) {
		flags = append(flags, FlagRoleMarkup)
	}
	out := cleaned
	if utf8.RuneCountInString(out) > max {
		out = string([]rune(out)[:max])
		flags = append(flags, FlagTruncated)
	}
	escaped := telemetry.SafeField("untrusted", out)
	if escaped != out {
		flags = append(flags, FlagControl)
	}
	return Text{Untrusted: escaped, Flags: flags}
}
