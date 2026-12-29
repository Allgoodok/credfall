package secret

// HiddenName is shown in place of a name that is shaped like a secret.
const HiddenName = "[hidden: shaped like a secret]"

// tokenMarks are pieces of text that only a credential holds.
var tokenMarks = []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "PRIVATE KEY"}

// LooksLikeSecret reports whether a value that should be a name, such as a
// profile, a user or a host, is shaped like a secret instead.
//
// A name field holds whatever its file says, and a secret pasted into the
// wrong line would otherwise be printed as a name. Three shapes are caught:
// a GitHub token prefix, 32 or more hexadecimal characters in a row, and 20
// or more letters and digits in a row that switch between upper case, lower
// case and digits the way random text does and words don't.
//
// It is a guess. A secret of no particular shape, such as a short password,
// can't be told from a name.
func LooksLikeSecret(s string) bool {
	for _, mark := range tokenMarks {
		if contains(s, mark) {
			return true
		}
	}
	class := func(c byte) int {
		switch {
		case c >= 'A' && c <= 'Z':
			return 1
		case c >= 'a' && c <= 'z':
			return 2
		case c >= '0' && c <= '9':
			return 3
		case c == '+' || c == '/' || c == '=':
			return 4
		}
		return 0
	}
	isHex := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
	}

	hexRun := 0
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			hexRun = 0
			continue
		}
		if hexRun++; hexRun >= 32 {
			return true
		}
	}

	for start := 0; start < len(s); {
		if class(s[start]) == 0 {
			start++
			continue
		}
		end := start
		letters, digits, switches := 0, 0, 0
		for ; end < len(s) && class(s[end]) != 0; end++ {
			switch class(s[end]) {
			case 1, 2:
				letters++
			case 3:
				digits++
			}
			if end > start && class(s[end]) != class(s[end-1]) {
				switches++
			}
		}
		if n := end - start; n >= 20 && letters > 0 && digits > 0 && switches*100 >= 45*(n-1) {
			return true
		}
		start = end
	}
	return false
}

// Name returns a name as it may be shown: unchanged, or HiddenName if it is
// shaped like a secret.
func Name(s string) string {
	if LooksLikeSecret(s) {
		return HiddenName
	}
	return s
}
