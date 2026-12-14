package mcpoauth

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// CleanName removes formatting and non-whitespace controls, collapses whitespace, and limits the name to 120 runes.
func CleanName(name string) string {
	var result strings.Builder
	length := 0
	space := false
	for _, r := range name {
		switch {
		case isNameFormat(r):
			continue
		case unicode.IsSpace(r):
			space = length > 0
			continue
		case unicode.IsControl(r):
			continue
		}
		if space && length < 119 {
			result.WriteByte(' ')
			length++
		} else if length >= 120 || space {
			break
		}
		result.WriteRune(r)
		length++
		space = false
	}
	return result.String()
}

func isNameFormat(r rune) bool {
	switch {
	case r >= 0x0600 && r <= 0x0605, r >= 0x0890 && r <= 0x0891,
		r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x206f,
		r >= 0xfff9 && r <= 0xfffb, r >= 0x13430 && r <= 0x1343f,
		r >= 0x1bca0 && r <= 0x1bca3, r >= 0x1d173 && r <= 0x1d17a,
		r >= 0xe0020 && r <= 0xe007f:
		return true
	}
	switch r {
	case 0x00ad, 0x061c, 0x06dd, 0x070f, 0x08e2, 0x180e, 0xfeff, 0x110bd, 0x110cd, 0xe0001:
		return true
	}
	return false
}

// FoldName normalizes compatibility forms and folds common lookalikes for display warnings.
func FoldName(name string) string {
	return strings.Join(foldedWords(name), "")
}

// LookalikeOf returns the longest protected name matched by adjacent whole folded words.
// When matches have equal length, the last matching protected name wins.
func LookalikeOf(name string, protected []string) string {
	words := foldedWords(name)
	match := ""
	longest := 0
	for _, candidate := range protected {
		folded := FoldName(candidate)
		length := utf8.RuneCountInString(folded)
		if length == 0 || length < longest {
			continue
		}
		if matchesFoldedWords(words, folded) {
			match, longest = candidate, length
		}
	}
	return match
}

func matchesFoldedWords(words []string, name string) bool {
	for start := range words {
		remaining := name
		for _, word := range words[start:] {
			var ok bool
			remaining, ok = strings.CutPrefix(remaining, word)
			if !ok {
				break
			}
			if remaining == "" {
				return true
			}
		}
	}
	return false
}

func foldedWords(name string) []string {
	name = strings.Map(func(r rune) rune {
		if isNameFormat(r) {
			return -1
		}
		return r
	}, name)
	name = strings.Map(func(r rune) rune {
		r = foldRune(r)
		if nameAlphanumeric(r) || !unicode.IsMark(r) {
			return r
		}
		return -1
	}, norm.NFKC.String(name))
	return strings.FieldsFunc(name, func(r rune) bool { return !nameAlphanumeric(r) })
}

func nameAlphanumeric(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Other_Alphabetic, r)
}

func foldRune(r rune) rune {
	switch r {
	case 'Ν':
		return 'n'
	case 'Ӏ', 'ı', 'ӏ':
		return 'l'
	}
	r = unicode.ToLower(r)
	switch r {
	case 'а', 'α':
		return 'a'
	case 'в', 'β':
		return 'b'
	case 'с', 'ϲ', 'ς', 'σ':
		return 'c'
	case 'ԁ':
		return 'd'
	case 'е', 'ε':
		return 'e'
	case 'һ', 'н', 'η':
		return 'h'
	case 'i', 'l', '1', 'і', 'ι':
		return 'l'
	case 'ј':
		return 'j'
	case 'к', 'κ':
		return 'k'
	case 'м', 'μ':
		return 'm'
	case 'ν':
		return 'v'
	case '0', 'о', 'ο':
		return 'o'
	case 'р', 'ρ':
		return 'p'
	case 'ѕ':
		return 's'
	case 'т', 'τ':
		return 't'
	case 'х', 'χ':
		return 'x'
	case 'у', 'υ':
		return 'y'
	case 'ζ':
		return 'z'
	default:
		return r
	}
}
