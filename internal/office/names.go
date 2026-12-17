package office

import (
	"bufio"
	"os"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
)

// Names reserved on every domain of this office (CLAUDE brief, "Имена адресов";
// PROTOCOL.md section 4.2).
var defaultReserved = []string{
	// RFC 2142 and RFC 5321.
	"postmaster", "abuse", "hostmaster", "webmaster", "security", "noc",
	// Service names.
	"admin", "administrator", "root", "system", "support", "help", "info",
	"contact", "team", "staff", "official", "noreply", "no-reply",
	"mailer-daemon", "bounce", "test",
}

// Project names; a new name is also compared with these after folding
// look-alike characters and separators.
var projectNames = []string{"dearpost", "writeme", "fruity"}

// Reserved decides whether a local part may be registered.
type Reserved struct {
	exact map[string]bool
}

// NewReserved builds the reserved set from the defaults plus an optional file
// with one name per line (for example, mailboxes that already exist on an
// ordinary mail server in front of this office).
func NewReserved(file string) (*Reserved, error) {
	r := &Reserved{exact: map[string]bool{}}
	for _, n := range defaultReserved {
		r.exact[n] = true
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.ToLower(strings.TrimSpace(sc.Text()))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if at := strings.IndexByte(line, '@'); at >= 0 {
				line = line[:at]
			}
			r.exact[line] = true
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// IsReserved reports whether the local part of a normalized address is
// reserved.
func (r *Reserved) IsReserved(address string) bool {
	local, _ := dearpost.SplitAddress(address)
	if r.exact[local] {
		return true
	}
	folded := fold(local)
	for _, n := range defaultReserved {
		if fold(n) == folded {
			return true
		}
	}
	for _, p := range projectNames {
		if strings.Contains(folded, fold(p)) {
			return true
		}
	}
	return false
}

// fold removes separators and maps look-alike characters, so that
// "dear-p0st" and "dearpost" compare equal.
func fold(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '.', '-', '_':
			continue
		case '0':
			c = 'o'
		case '1':
			c = 'l'
		case '3':
			c = 'e'
		case '4':
			c = 'a'
		case '5':
			c = 's'
		case '7':
			c = 't'
		case 'i':
			c = 'l'
		}
		b.WriteByte(c)
	}
	// "rn" looks like "m".
	return strings.ReplaceAll(b.String(), "rn", "m")
}
