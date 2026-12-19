package office

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up.
const testPeopleFile = `# mailboxes on the mail server
Owner.Name@fruity.email
bakery

# people
person: ivan vanya vania | sidorov sidorova sidoroff
Person: Anna Anya | Petrova Petrov
`

func testPeople(t testing.TB) *Names {
	t.Helper()
	file := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(file, []byte(testPeopleFile), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := NewNames(file)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReservedPeople: the main forms of the names of the people the
// operator lists are reserved on the office's own domains, and every other
// name stays free, so a namesake can still use their own name.
func TestReservedPeople(t *testing.T) {
	n := testPeople(t)
	for _, c := range []struct {
		rule  string
		names []string
	}{
		{"given and family names alone", []string{"ivan", "vanya", "vania", "sidorov", "sidorova", "sidoroff", "anna", "anya", "petrova", "petrov"}},
		{"both, in either order", []string{"ivan.sidorov", "sidorov_ivan", "ivansidorov", "vanya-sidorova", "sidoroff.vania", "anna.petrova", "petrov.anya"}},
		{"a given name's initial before a family name", []string{"isidorov", "i.sidorov", "i-sidorov", "v_sidorova", "vsidoroff", "apetrova", "a.petrov"}},
		{"after it, behind a separator", []string{"sidorov.i", "sidorova_v", "sidoroff-v", "petrova.a", "petrov_a"}},
		{"folded as every reserved name", []string{"iv4n.sidorov", "1van.sidorov", "s1d0rov", "i.v.a.n", "p3trova", "4nna-petrov4", "lvan"}},
		{"the operator's mailboxes, as before", []string{"owner.name", "ownername", "bakery"}},
	} {
		for _, name := range c.names {
			if !n.Reserved(name+"@writeme.here", true) {
				t.Errorf("%s: %s is free", c.rule, name)
			}
		}
	}
	// Free: a namesake's own variants, names that share only a given or a
	// family name with a listed person, and other people's names.
	for _, name := range []string{
		// The examples the rules are written for.
		"ivan.sidorov2", "ivansidorov.home", "real.ivan.sidorov", "iv.sidorov", "ivan.s", "siddorov", "anna.sidorova",
		// Digits, words, two-letter initials, a family name's initial.
		"sidorov.ivan.spb", "ivan.sidorov1985", "1985.ivan", "ivan2", "the.ivan", "ivan.sidorov.official", "mr.sidorov",
		"an.petrova", "va.sidoroff", "anna.p", "p.anya", "s.ivan", "vanya_s",
		// One letter doubled, swapped, added or left out.
		"ivann", "sidroov", "iavn", "anna.pertova", "ana.petrova", "petrovva.anna", "sidorovs",
		// An initial joined after a family name, or a digit for an initial:
		// family names of their own and namesakes' names.
		"sidorovi", "petrovaa", "petrova4", "4petrova", "1sidorov", "sidorov1", "sidorov.1", "sidoroff.1",
		// Another person's names.
		"sidorova.anna", "ivan.petrov", "petrov.ivan", "boris.sidorov", "ivan.ivanov", "maria.petrova",
		"a.sidorov", "i.petrova", "ivanova", "ivana", "sidorenko", "petrovich", "annabel", "vanessa",
		"sidor", "petra", "anka", "boris", "maria", "ivanandanna",
	} {
		if n.Reserved(name+"@writeme.here", true) {
			t.Errorf("%s is reserved", name)
		}
	}
	// Never on the domains the office hosts for their owners.
	for _, name := range []string{"ivan.sidorov", "anna", "isidorov", "petrov.anya"} {
		if n.Reserved(name+"@example.org", false) {
			t.Errorf("%s reserved on a hosted domain", name)
		}
	}
}

// TestPersonForms: a person makes exactly the main forms, joined before
// folding, and counts them as the limit does.
func TestPersonForms(t *testing.T) {
	p, err := parsePerson(" ivar .vika | nikov")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	p.forms(func(kind, initial byte, f string) {
		if initial != 0 {
			f = string(initial) + ":" + f
		}
		got = append(got, fmt.Sprint(kind, f))
	})
	// "ivar"+"nikov" folds "rn" to "m" as the name "ivar.nikov" does. The
	// initials are kept as written.
	want := []string{"0lvar", "0vlka", "0nlkov", "0lvamlkov", "0nlkovlvar", "0vlkanlkov", "0nlkovvlka", "1i:lnlkov", "2i:nlkovl", "1v:vnlkov", "2v:nlkovv"}
	if !slices.Equal(got, want) || p.count() != len(want) {
		t.Fatalf("forms %q, count %d", got, p.count())
	}
	n := newNames()
	if err := n.read(strings.NewReader("person: ivar | nikov\n"), "f"); err != nil {
		t.Fatal(err)
	}
	if !n.Reserved("ivar.nikov@writeme.here", true) || !n.Reserved("ivamikov@writeme.here", true) {
		t.Fatal("a form joined across \"r\" and \"n\" is free")
	}
}

// TestPersonInitials: a form with a one-letter initial counts only when
// the name is written as one: a letter first, or a letter after a separator
// last. A namesake's name with a digit and family names of their own that
// end in a letter stay free.
func TestPersonInitials(t *testing.T) {
	n := newNames()
	file := "person: artem | volkov\nperson: igor | zubov\nperson: stas | belov\nperson: timur | gorin\nperson: oleg | kotov\nperson: egor | lisin\n"
	if err := n.read(strings.NewReader(file), "f"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"volkova", "volkov4", "4volkov", "zubov1", "1zubov", "zubovi", "belovs", "belov5", "gorin7", "kotov0", "lisin3", "lisine",
		"volkov.4", "volkov_7", "volkov.ab", "volkov2", "volkov.artem2", "artem.volkov.photo", "volkovb", "av.volkov",
	} {
		if n.Reserved(name+"@writeme.here", true) {
			t.Errorf("%s is reserved", name)
		}
	}
	for _, name := range []string{
		"a.volkov", "avolkov", "a_volkov", "a-volkov", "volkov.a", "volkov_a", "volkov-a", "i.zubov", "izubov", "zubov.i",
		"s.belov", "belov-s", "tgorin", "gorin_t", "o.kotov", "kotov.o", "e.lisin", "lisin.e", "artem", "volkov", "volkov.artem",
	} {
		if !n.Reserved(name+"@writeme.here", true) {
			t.Errorf("%s is free", name)
		}
	}
}

// TestPersonInitialAsWritten: the initial of a form is compared as
// written, not folded: "i" and "l" fold to one letter, so the initial forms
// of Igor Zubov's name would otherwise take those of a namesake, Lev Zubov.
// "rn" still counts as "m", as it looks like one.
func TestPersonInitialAsWritten(t *testing.T) {
	n := newNames()
	if err := n.read(strings.NewReader("person: igor | zubov\nperson: lev | orlov\nperson: maria | novak\nperson: roman | nikolaev\n"), "f"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"i.zubov", "izubov", "zubov.i", "zubov_i", // Igor Zubov
		"l.orlov", "lorlov", "orlov.l", // Lev Orlov
		"m.novak", "mnovak", "novak.m", "rn.novak", "rnnovak", "novak.rn", "novak-rn", // Maria Novak, "rn" for "m"
		"r.nikolaev", "rnikolaev", "nikolaev.r", // Roman Nikolaev: "r" then the family name's "n"
		"lgor.zubov", "1gor.zubov", "igor.zub0v", // whole forms are folded as before
	} {
		if !n.Reserved(name+"@writeme.here", true) {
			t.Errorf("%s is free", name)
		}
	}
	for _, name := range []string{
		"l.zubov", "lzubov", "zubov.l", "zubov-l", // a namesake, L. Zubov
		"i.orlov", "iorlov", "orlov.i", // I. Orlov
		"1.zubov", "1zubov", "zubov.1", // a digit is no initial
		"novakrn", "novak.r", "r.novak", "n.novak", // no "m" written
		"m.nikolaev", "mikolaev", // "m" is not "r" then "n"
	} {
		if n.Reserved(name+"@writeme.here", true) {
			t.Errorf("%s is reserved", name)
		}
	}
}

// TestReservedFileBOM: a byte order mark an editor writes first is not
// part of the first line.
func TestReservedFileBOM(t *testing.T) {
	n := newNames()
	if err := n.read(strings.NewReader("\ufeffperson: anna | kolar\n\ufeffbakery\n"), "f"); err == nil {
		t.Fatal("a byte order mark after line 1 is read")
	}
	n = newNames()
	if err := n.read(strings.NewReader("\ufeffperson: anna | kolar\n"), "f"); err != nil {
		t.Fatal(err)
	}
	if !n.Reserved("anna.kolar@writeme.here", true) {
		t.Fatal("the first line is lost")
	}
}

// TestReservedPeopleSize: the forms are kept as 8-byte hashes, so the
// lookup does not depend on how many there are.
func TestReservedPeopleSize(t *testing.T) {
	n := benchPeople(t)
	upper := 0
	for _, line := range strings.Split(benchPeopleFile, "\n") {
		if rest, ok := strings.CutPrefix(line, "person: "); ok {
			p, err := parsePerson(rest)
			if err != nil {
				t.Fatal(err)
			}
			upper += p.count()
		}
	}
	t.Logf("2 people with 15 given and 10 family spellings each: %d forms (%d before duplicates go), %d bytes", len(n.people), upper, len(n.people)*8)
	if len(n.people) == 0 || len(n.people) > upper || upper > 2*(2*15*10+2*15*10+15+10) {
		t.Fatalf("%d forms, at most %d", len(n.people), upper)
	}
}

// TestReservedFileMalformed: a line the office cannot read stops it with
// the line's number, so it never runs on half a file.
func TestReservedFileMalformed(t *testing.T) {
	many := func(prefix string, k int) string {
		var b strings.Builder
		for i := range k {
			fmt.Fprintf(&b, " %s%c%c%c", prefix, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		return b.String()
	}
	for _, c := range []struct {
		line, want string
	}{
		{"person: ivan sidorov", "person: GIVEN"},
		{"person: ivan | sidorov | x", "person: GIVEN"},
		{"person: | sidorov", "given names and family names"},
		{"person: ivan |", "given names and family names"},
		{"person:|", "given names and family names"},
		{"person: ivan iv@n | sidorov", "given name 2: not a name: only letters"},
		{"person: o'brien | x", "given name 1: not a name: only letters"},
		{"person: ivan | sidorov " + strings.Repeat("s", maxFileName+1), "family name 2: not a name of 1 to 32"},
		{"person: --- | sidorov", "given name 1: not a name of 1 to 32"},
		{"person: ivan | sidorov\x00", "family name 1: not a name: only letters"},
		{"person: \u0438van | sidorov", "given name 1: not a name: only letters"}, // Cyrillic
		{"person:" + many("g", 1000) + " |" + many("f", 600), "more than"},        // 2*1000*600 + ...
		{"ivan sidorov", "a line is a name, name@domain or person: GIVEN"},
		{"persons: ivan | sidorov", "a line is a name"},
		{"@fruity.email", "not a name of 1 to 32"},
		{strings.Repeat("s", maxFileName+1) + "@fruity.email", "not a name of 1 to 32"},
		{"|", "a line is a name"},
		{"...", "not a name of 1 to 32"},
		{strings.Repeat("a", 70_000), "too long"},
	} {
		file := filepath.Join(t.TempDir(), "reserved")
		os.WriteFile(file, []byte("# people\nsales\n"+c.line+"\nperson: ivan | sidorov\n"), 0o600)
		n, err := NewNames(file)
		if err == nil || n != nil || !strings.Contains(err.Error(), file+":3:") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.60q: %v", c.line, err)
		}
		// The error never repeats a name from the file.
		if err != nil && (strings.Contains(err.Error(), "ivan") || strings.Contains(err.Error(), "sidorov")) {
			t.Errorf("%.60q: the error names a person: %v", c.line, err)
		}
	}
	// Spread over lines, the forms are counted together: 25 lines of
	// 2*200*100 + 2*1*100 + 200 + 100 = 40,500 forms each.
	var b strings.Builder
	for range 25 {
		fmt.Fprintf(&b, "person:%s |%s\n", many("g", 200), many("f", 100))
	}
	if err := newNames().read(strings.NewReader(b.String()), "f"); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("forms over many lines: %v", err)
	}
	if _, err := NewNames(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

// TestReservedPeopleAtRegistration: the office refuses a listed person's
// main forms as it refuses issued names, and keeps a namesake's.
func TestReservedPeopleAtRegistration(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	w.offices["a.test"].names = testPeople(t)
	refusal := func(name string) client.APIError {
		_, err := w.register(name, p.ios(w.clk, name+"-apple"), nil)
		var ae *client.APIError
		if !errors.As(err, &ae) {
			t.Fatalf("%s: %v", name, err)
		}
		return *ae
	}
	if _, err := w.register("boris.novak@a.test", p.ios(w.clk, "boris-apple"), nil); err != nil {
		t.Fatal(err)
	}
	issued := refusal("boris.novak@a.test")
	for _, name := range []string{"ivan.sidorov@a.test", "i.sidorov@a.test", "sid0rov-vanya@a.test", "bakery@a.test"} {
		if got := refusal(name); got.Status != issued.Status || got.Code != issued.Code || got.Message != issued.Message || got.Code != dearpost.ErrCodeNameTaken {
			t.Errorf("%s: %+v, an issued name gets %+v", name, got, issued)
		}
	}
	// A namesake and a stranger keep their names.
	for _, name := range []string{"ivan.sidorov2@a.test", "anna.sidorova@a.test"} {
		if _, err := w.register(name, p.ios(w.clk, name+"-apple"), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestOpenRegistrationListsNoPeople: an office with open registration has
// no account to limit refused names by, so anyone could learn the people
// listed by trying their names: it refuses to start with person lines,
// without naming them, and starts with names alone. Closed and attested
// offices start with them.
func TestOpenRegistrationListsNoPeople(t *testing.T) {
	people := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(people, []byte(testPeopleFile), 0o600); err != nil {
		t.Fatal(err)
	}
	names := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(names, []byte("bakery\nfront.desk@a.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t, "a.test")
	cfg.Registration, cfg.ReservedFile = RegistrationOpen, people
	o, err := New(cfg)
	if err == nil {
		o.Close()
		t.Fatal("an open office started with people listed")
	}
	if !strings.Contains(err.Error(), "person: lines") || !strings.Contains(err.Error(), "-registration attested or closed") ||
		strings.Contains(err.Error(), "ivan") || strings.Contains(err.Error(), "sidorov") {
		t.Fatalf("refused with %v", err)
	}
	for _, c := range []struct{ mode, file string }{
		{RegistrationOpen, names},
		{RegistrationClosed, people},
	} {
		cfg := testConfig(t, "a.test")
		cfg.Registration, cfg.ReservedFile = c.mode, c.file
		o, err := New(cfg)
		if err != nil {
			t.Fatalf("%s office with %s: %v", c.mode, filepath.Base(c.file), err)
		}
		o.Close()
	}
}

// FuzzReservedFile: NewNames never panics on a file, whatever it holds,
// and either fails or keeps within its limits.
func FuzzReservedFile(f *testing.F) {
	f.Add([]byte(testPeopleFile))
	f.Add([]byte("person: a | b\nperson: ab.c-d | e_f g\n"))
	f.Add([]byte("person: ivan |\n"))
	f.Add([]byte("x@y\n#\n\n|:\n"))
	f.Add([]byte("person:  .ivar   -1 | rn.n\r\nPERSON: x|y\n"))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := os.CreateTemp(dir, "reserved")
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(file.Name())
		file.Write(data)
		file.Close()
		n, err := NewNames(file.Name())
		if err != nil {
			if n != nil {
				t.Fatal("rules returned with an error")
			}
			return
		}
		if len(n.people) > maxPersonForms {
			t.Fatalf("%d forms", len(n.people))
		}
		for _, name := range []string{"ivan", "ivan.sidorov", "a.b", "abc", "z9z"} {
			n.Reserved(name+"@writeme.here", true)
		}
	})
}

// benchPeopleFile lists two made-up people with 15 spellings of their
// given names and 10 of their family names each.
const benchPeopleFile = `person: ivan iwan ivane vanya vania vanja vanyusha vanechka ivanushka ivasha ivashka ivanko vanyok ivanchik vano | sidorov sidorova sidoroff sidorow sidorowa sydorov sydorova sidorovs sidorovas sidorovich
person: anna ana anya anja ania annie anka anechka annushka nyura nyusha anyuta annette hanna ganna | petrova petrov petroff petrow petrowa petrovs petrovas petrovna petrowna pietrowa
`

func benchPeople(t testing.TB) *Names {
	t.Helper()
	n := newNames()
	if err := n.read(strings.NewReader(benchPeopleFile), "bench"); err != nil {
		t.Fatal(err)
	}
	return n
}

func BenchmarkReservedPeople(b *testing.B) {
	n := benchPeople(b)
	names := []string{"ivan.sidorov@writeme.here", "boris.kuznetsov@writeme.here", "real.ivanushka.s@writeme.here", "anna.k.smith1990@writeme.here", "theodora.fitzgerald@writeme.here"}
	b.ReportMetric(float64(len(n.people)), "forms")
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		n.Reserved(names[i%len(names)], true)
		i++
	}
}
