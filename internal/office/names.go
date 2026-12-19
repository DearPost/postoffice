package office

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/DearPost/protocol/go/dearpost"
)

// Name rules (the brief, "Имена адресов"; PROTOCOL.md, sections 4.2 and
// 4.3). Syntax is checked by dearpost.NormalizeAddress. On top of it:
//
//   - names for mail operations (RFC 2142, RFC 5321) on every domain;
//   - service names, names for tests and examples and the project's names
//     on the office's own domains;
//   - names of ordinary mailboxes the operator lists (-reserved-file);
//   - the main forms of the names of people the operator lists
//     (-reserved-file) on the office's own domains;
//   - a short list of slurs on every domain.
//
// Reserved names are compared after folding look-alike characters, so
// "p0stmaster" and "no_reply" are reserved too. Project names are also
// refused inside longer names and after the edits that make a name look
// like them without being an ordinary word: a doubled letter, two
// adjacent letters swapped, "vv" for "w" and "cl" for "d". Other one-letter
// changes make ordinary words ("fruit", "nearpost") and are allowed. Names
// that look like an issued name are refused by the skeleton rule (store).
// A listed person's forms are only compared after folding: a namesake
// still gets "ivan.sidorov2" or "sidorov.ivan.spb".
//
// The public rules (Public) are in this code for anyone to read, so a
// refusal by them tells nothing. The operator's file (Listed) is private:
// a name it lists is refused only once the request is attested, with the
// answer an issued name gets (registration.go).

// rfcNames must reach the operator on every domain (RFC 2142, RFC 5321).
var rfcNames = []string{"postmaster", "abuse", "hostmaster", "webmaster", "security", "noc"}

// serviceNames are reserved on the office's own domains: the office and its
// operator may need them, and from anyone else they would pass for the
// service. "yourname" is the example of a person's own address on the sites
// and in the apps, so nobody may ever have it.
var serviceNames = []string{
	"admin", "administrator", "root", "system", "support", "help", "info", "contact", "team", "staff", "official", "noreply", "no-reply", "mailer-daemon", "bounce", exampleName,
	"owner", "operator", "moderator", "office", "postoffice", "service", "services", "account", "accounts", "login", "signup", "register", "registration", "password", "verify", "verification",
	"notification", "notifications", "alert", "alerts", "mail", "email", "webmail", "mailbox", "inbox", "smtp", "imap", "www", "app", "api",
	"privacy", "legal", "gdpr", "dpo", "compliance", "complaints", "report", "reports", "spam", "feedback", "press", "media", "news", "newsletter", "sales", "billing", "payment", "payments", "donate", "donations",
}

// exampleName is the local part of the example address.
const exampleName = "yourname"

// testNames are reserved on the office's own domains, with digits around
// them too ("test1", "demo-2024"): words people type to try things out or
// write in examples. Letters would go to whoever held such an address. Words
// that are also names of people (dev, beta, anon) are not here.
var testNames = []string{
	"test", "tests", "testing", "tester", "testuser", "testaccount", "testmail", "testemail", "demo", "demos", "demouser", "demoaccount",
	"example", "examples", "sample", "samples", "dummy", "placeholder", "temp", "tmp", "temporary", "trial", "sandbox", "staging", "preview", "debug",
	"user", "username", "guest", "anonymous", "nobody", "someone", "somebody", "anyone", "anybody", "everyone", "everybody", "unknown", "null", "undefined", "none", "default",
	"name", "myname", "firstname", "lastname", "myaddress", "youraddress", "johndoe", "janedoe", "foobar", "asdf", "qwerty", "loremipsum",
}

// projectNames are reserved on the office's own domains, with variants. The
// operator adds the names of their own service (Config.ProjectNames).
var projectNames = []string{"dearpost"}

// minProjectName is the shortest name an operator may add: it is refused
// anywhere in a name, so a short one would take ordinary names away.
const minProjectName = 5

//go:embed offensive.txt
var offensiveList string

// Names decides which local parts may be registered.
type Names struct {
	own      map[string]bool // folded service and test names, reserved on the office's own domains
	tests    map[string]bool // test names as written, reserved there with digits around them
	file     map[string]bool // folded names of the operator's file, reserved on the office's own domains
	every    map[string]bool // folded names reserved on every domain
	contains []string        // folded words refused anywhere in a name, every domain
	projects []string        // folded project names
	// people holds the folded forms of the names of the people the
	// operator lists, each with its kind (formWhole, formInitialFirst,
	// formInitialLast), as sorted hashes under seed: 8 bytes a form however
	// long the name, so even maxPersonForms of them take 8 MB. Two forms
	// with one hash only refuse a name that is free, with a chance of one
	// in 2^64 divided by their number.
	people []uint64
	seed   maphash.Seed
}

// Kinds of the forms of a person's name. A form with an initial counts
// only when the name is written as one (listedPerson).
const (
	formWhole        byte = iota // G, F, G+F and F+G
	formInitialFirst             // I+F
	formInitialLast              // F+I
)

// Limits of the reserved file.
const (
	maxPersonForms = 1_000_000 // forms of all people together, before duplicates go
	maxFileName    = 32        // folded characters of a name or a spelling
)

// NewNames builds the rules from the defaults plus an optional file
// (-reserved-file, see the README) whose lines are names, for example
// mailboxes that already exist on an ordinary mail server in front of this
// office, or people, whose names are reserved in their main forms. A line
// it cannot read fails it, with the line's number: the office never runs
// on a file read in part. projects are names of the operator's service,
// reserved with their variants like the project's own.
func NewNames(file string, projects ...string) (*Names, error) {
	n := newNames()
	for _, p := range projects {
		if !isProjectName(p) {
			return nil, fmt.Errorf("project name %q: want %d to %d letters a-z", p, minProjectName, maxFileName)
		}
		n.projects = append(n.projects, fold(p))
	}
	if file == "" {
		return n, nil
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := n.read(f, file); err != nil {
		return nil, err
	}
	return n, nil
}

// newNames returns the default rules.
func newNames() *Names {
	n := &Names{own: map[string]bool{}, tests: map[string]bool{}, file: map[string]bool{}, every: map[string]bool{}, seed: maphash.MakeSeed()}
	for _, s := range rfcNames {
		n.every[fold(s)] = true
	}
	for _, s := range serviceNames {
		n.own[fold(s)] = true
	}
	for _, s := range testNames {
		n.own[fold(s)], n.tests[s] = true, true
	}
	for _, p := range projectNames {
		n.projects = append(n.projects, fold(p))
	}
	for _, line := range strings.Split(offensiveList, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "*"):
			n.contains = append(n.contains, fold(line[1:]))
		default:
			n.every[fold(line)] = true
		}
	}
	return n
}

// read adds the names of a reserved file, named source in errors. Each
// line is empty, a comment (#), a name or name@domain, reserved as it is
// on the office's own domains, or a person:
//
//	person: GIVEN1 GIVEN2 ... | FAMILY1 FAMILY2 ...
//
// with the spellings of the person's given names and of their family
// names (transliterations, diminutives, feminine forms), whose main forms
// are reserved on the office's own domains (person.forms).
func (n *Names) read(r io.Reader, source string) error {
	sc := bufio.NewScanner(r)
	total, no := 0, 0
	for sc.Scan() {
		no++
		text := sc.Text()
		if no == 1 {
			// A byte order mark some editors write first.
			text = strings.TrimPrefix(text, "\ufeff")
		}
		line := strings.ToLower(strings.TrimSpace(text))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "person:"); ok {
			p, err := parsePerson(rest)
			if err == nil && total+p.count() > maxPersonForms {
				err = fmt.Errorf("the people listed make more than %d forms of their names", maxPersonForms)
			}
			if err != nil {
				return fmt.Errorf("%s:%d: %w", source, no, err)
			}
			total += p.count()
			p.forms(func(kind, initial byte, form string) {
				n.people = append(n.people, n.formHash(kind, initial, form))
			})
			continue
		}
		name, _, _ := strings.Cut(line, "@")
		if err := checkFileName(name); err != nil {
			return fmt.Errorf("%s:%d: a line is a name, name@domain or person: GIVEN ... | FAMILY ...; %w", source, no, err)
		}
		n.file[fold(name)] = true
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s:%d: %w", source, no+1, err)
	}
	slices.Sort(n.people)
	n.people = slices.Compact(n.people)
	return nil
}

// person is one person line: the spellings of their given and family
// names as written, lowercased.
type person struct {
	given, family []string
	initials      []byte // the first letter of each given name, as written
}

func parsePerson(s string) (person, error) {
	givenPart, familyPart, ok := strings.Cut(s, "|")
	if !ok || strings.Contains(familyPart, "|") {
		return person{}, errors.New("a person line is person: GIVEN ... | FAMILY ...")
	}
	var p person
	var err error
	if p.given, err = nameTokens(givenPart, "given name"); err != nil {
		return person{}, err
	}
	if p.family, err = nameTokens(familyPart, "family name"); err != nil {
		return person{}, err
	}
	for _, g := range p.given {
		// A given name written with a digit first has no initial.
		if g = strings.TrimLeft(g, ".-_"); g != "" && isLetter(g[0]) && !slices.Contains(p.initials, g[0]) {
			p.initials = append(p.initials, g[0])
		}
	}
	return p, nil
}

// nameTokens splits a list of spellings; each is a name (checkFileName),
// and the list is not empty. Errors tell which spelling is wrong by its
// place, never by the name, which may be a real person's.
func nameTokens(s, what string) ([]string, error) {
	var out []string
	for i, t := range strings.Fields(s) {
		if err := checkFileName(t); err != nil {
			return nil, fmt.Errorf("%s %d: %w", what, i+1, err)
		}
		out = appendNew(out, t)
	}
	if len(out) == 0 {
		return nil, errors.New("a person line needs given names and family names")
	}
	return out, nil
}

// checkFileName checks a name or a spelling of the reserved file: letters
// a-z, digits, '.', '-' and '_', 1 to maxFileName characters once folded.
// Anything else could never match a name and is a mistake in the file.
func checkFileName(t string) error {
	for i := 0; i < len(t); i++ {
		if c := t[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return errors.New("not a name: only letters a-z, digits, '.', '-' and '_'")
		}
	}
	if l := len(fold(t)); l == 0 || l > maxFileName {
		return fmt.Errorf("not a name of 1 to %d characters once folded", maxFileName)
	}
	return nil
}

func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// forms calls f with each main form of the person's name, its kind and,
// for a form with an initial, the initial as written: each given name G
// and each family name F alone, G+F and F+G, and I+F and F+I, where I is
// the first letter of a given name. Forms are folded as names are, the
// spellings joined before folding, as a name typed with them is folded
// whole ("r" and "n" across the join fold to "m"). Other forms of the name
// stay free for namesakes; the operator lists any more as names.
func (p person) forms(f func(kind, initial byte, form string)) {
	for _, g := range p.given {
		f(formWhole, 0, fold(g))
	}
	for _, fam := range p.family {
		f(formWhole, 0, fold(fam))
		for _, g := range p.given {
			f(formWhole, 0, fold(g+fam))
			f(formWhole, 0, fold(fam+g))
		}
		for _, i := range p.initials {
			f(formInitialFirst, i, fold(string(i)+fam))
			f(formInitialLast, i, fold(fam+string(i)))
		}
	}
}

// count is how many forms the person makes before duplicates go.
func (p person) count() int {
	g, fam, i := len(p.given), len(p.family), len(p.initials)
	return 2*g*fam + 2*i*fam + g + fam
}

// Reserved reports whether the local part of a normalized address is
// reserved, by a public rule or by the operator's file. ownDomain is true
// for the office's own domains and false for domains it hosts for their
// owners, where only names for mail operations and slurs are reserved.
func (n *Names) Reserved(address string, ownDomain bool) bool {
	return n.Public(address, ownDomain) || n.Listed(address, ownDomain)
}

func isProjectName(s string) bool {
	return len(s) >= minProjectName && len(s) <= maxFileName && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz") == ""
}

// Grantable reports whether a public rule reserves a normalized address
// only because the office or its operator may need it, such as
// postoffice@, so that the operator may grant it
// (grant-name). Nobody gets an address that mail operations or a service
// address need, one people type in tests and examples, one that imitates
// the project, or a slur.
func (n *Names) Grantable(address string, ownDomain bool) bool {
	local, _ := dearpost.SplitAddress(address)
	return ownDomain && local != exampleName && slices.Contains(serviceNames, local) && !dearpost.IsServiceName(address)
}

// Listed reports whether the operator's file reserves the local part of a
// normalized address: a name line or a form of a person's name. It never
// does on domains the office hosts for their owners.
func (n *Names) Listed(address string, ownDomain bool) bool {
	if !ownDomain {
		return false
	}
	local, _ := dearpost.SplitAddress(address)
	f := fold(local)
	return n.file[f] || n.listedPerson(local, f)
}

// Public reports whether a public rule reserves the local part of a
// normalized address: names for mail operations, service, test and project
// names and slurs.
func (n *Names) Public(address string, ownDomain bool) bool {
	local, _ := dearpost.SplitAddress(address)
	f := fold(local)
	if n.every[f] {
		return true
	}
	for _, w := range n.contains {
		if strings.Contains(f, w) {
			return true
		}
	}
	if !ownDomain {
		return false
	}
	if n.own[f] || n.tests[withoutDigits(local)] {
		return true
	}
	c := confusable(f)
	for _, p := range n.projects {
		// Inside a longer name too ("anna.dearpost", "deaarpost.anna").
		for l := len(p) - 1; l <= len(p)+1; l++ {
			for i := 0; i+l <= len(c); i++ {
				if looksLike(c[i:i+l], p) {
					return true
				}
			}
		}
	}
	return false
}

// withoutDigits drops the separators of a local part and the digits at its
// ends: "demo-2024" and "2demo" become "demo". Digits are not folded first,
// so "test4" is a test name while "testa", a family name, is not.
func withoutDigits(local string) string {
	s := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' {
			return -1
		}
		return r
	}, local)
	return strings.Trim(s, "0123456789")
}

// listedPerson reports whether the local part local, folded f, is a main
// form of the name of a person the operator lists: a few lookups in the
// sorted hashes, however many people are listed. A form with an initial
// counts only when the name is written as one, so it does not take the
// names of namesakes and of other families:
//
//   - I+F when the name starts with a letter, not a digit: "a.volkov" and
//     "avolkov", but not "4volkov";
//   - F+I when the initial is a letter after a separator: "volkov.a",
//     "volkov_a" and "volkov-a", but not "volkova", "volkovs" or
//     "volkov4", which are often names of their own.
//
// The initial is compared as written, not folded: "i" and "l" fold to one
// letter, but "l.zubov" is not a form of Igor Zubov's name, it is Lev
// Zubov's. Only "rn" counts as "m", as it looks like one: "rn.novak" and
// "novak.rn" are forms of Maria Novak's name.
func (n *Names) listedPerson(local, f string) bool {
	if len(n.people) == 0 || local == "" {
		return false
	}
	if n.hasForm(formWhole, 0, f) {
		return true
	}
	if strings.HasPrefix(local, "rn") && n.hasForm(formInitialFirst, 'm', f) {
		return true
	}
	if isLetter(local[0]) && n.hasForm(formInitialFirst, local[0], f) {
		return true
	}
	l := len(local)
	if l >= 4 && isSeparator(local[l-3]) && strings.HasSuffix(local, "rn") && n.hasForm(formInitialLast, 'm', f) {
		return true
	}
	return l >= 3 && isSeparator(local[l-2]) && isLetter(local[l-1]) && n.hasForm(formInitialLast, local[l-1], f)
}

func (n *Names) hasForm(kind, initial byte, f string) bool {
	_, ok := slices.BinarySearch(n.people, n.formHash(kind, initial, f))
	return ok
}

// formHash is the hash of a form of a person's name of the given kind,
// with its initial as written (0 for a whole form).
func (n *Names) formHash(kind, initial byte, form string) uint64 {
	var h maphash.Hash
	h.SetSeed(n.seed)
	h.WriteByte(kind)
	h.WriteByte(initial)
	h.WriteString(form)
	return h.Sum64()
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' }

func isSeparator(c byte) bool { return c == '.' || c == '-' || c == '_' }

// confusable reads letter pairs that look like one letter as that letter,
// after folding: "vv" as "w" and "cl" as "d".
func confusable(f string) string {
	return strings.NewReplacer("vv", "w", "cl", "d").Replace(f)
}

// looksLike reports whether the folded name s looks like the folded name
// p: equal, or one doubled letter or one swap of adjacent letters away.
// Substitutions, insertions and deletions of other letters are not
// counted: they make ordinary words.
func looksLike(s, p string) bool {
	switch {
	case s == p:
		return true
	case len(s) == len(p)+1:
		return collapsesTo(s, p)
	case len(s)+1 == len(p):
		return collapsesTo(p, s)
	case len(s) == len(p):
		i := 0
		for i < len(s) && s[i] == p[i] {
			i++
		}
		return i+1 < len(s) && s[i] == p[i+1] && s[i+1] == p[i] && s[i+2:] == p[i+2:]
	}
	return false
}

// collapsesTo reports whether removing one letter of a doubled pair in
// long gives short.
func collapsesTo(long, short string) bool {
	for i := 0; i+1 < len(long); i++ {
		if long[i] == long[i+1] && long[:i]+long[i+1:] == short {
			return true
		}
	}
	return false
}

// fold removes separators and maps look-alike characters, so that
// "dear-p0st" and "dearpost" compare equal.
func fold(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '.', '-', '_':
			continue
		case '0':
			c = 'o'
		case '1', 'i':
			c = 'l'
		case '3':
			c = 'e'
		case '4':
			c = 'a'
		case '5':
			c = 's'
		case '7':
			c = 't'
		case 'n':
			// "rn" looks like "m".
			if len(b) > 0 && b[len(b)-1] == 'r' {
				b[len(b)-1] = 'm'
				continue
			}
		}
		b = append(b, c)
	}
	return string(b)
}
