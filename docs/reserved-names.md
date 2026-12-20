# Reserved names

Names the office's own domains never give out: the built-in ones, and those an operator adds with `-reserved-file`, people's names included.

- [Built-in names](#built-in-names)
- [The reserved names file](#the-reserved-names-file)
- [Person lines](#person-lines)
- [How a listed person gets their own address](#how-a-listed-person-gets-their-own-address)

## Built-in names

On its own domains the office never gives out:

- the role names mail needs: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`;
- service names: `admin`, `administrator`, `root`, `system`, `support`, `help`, `info`, `contact`, `team`, `staff`, `official`, `noreply`, `no-reply`, `mailer-daemon`, `bounce`, `owner`, `billing`, `login` and others, and `yourname`, the example address of the sites and apps;
- names people type in tests and examples: `test`, `demo`, `example`, `user` and others, with digits around them too;
- `dearpost` and the names in `-project-names`, with their look-alikes;
- a short list of slurs.

## The reserved names file

`-reserved-file` adds names on top of the built-in ones, for example the mailboxes of a mail server in front of the office ([Old email](old-email.md#the-servers-own-mailboxes)). It never applies to domains the office hosts for their owners.

A name the file reserves is refused only to a signed-in, attested request, exactly as an issued name is (`409 name-taken`, see [Refused names](registration.md#refused-names)), so nothing tells that a name is listed.

The file is local configuration of the operator: it may hold the names of real people, so keep it out of repositories, images and backups shared with others. The office reads it once at start, so a restart picks up changes. A line it cannot read stops the office with the file's name and the line's number; it never runs on part of the file.

Each line is one of:

- empty, or a comment starting with `#`;
- `name` or `name@domain`: one name, for example a mailbox on a mail server in front of the office. The domain is ignored;
- `person: GIVEN1 GIVEN2 ... | FAMILY1 FAMILY2 ...`: one person, with the spellings of their given names before `|` and of their family names after it (transliterations, diminutives, feminine forms). An office with `-registration open` refuses to start with person lines: it has no account to limit refused names by, so anyone could learn the people listed by trying names. List people only with `attested` or `closed` registration.

Names and spellings use letters `a-z`, digits, `.`, `-` and `_`, and have 1 to 32 characters once folded. Upper case is read as lower case. A byte order mark at the start of the file is ignored.

## Person lines

A person line reserves only the main forms of the person's name. With G a given name, F a family name and I the first letter of a given name, the forms are:

- each G and each F alone;
- G+F and F+G;
- I+F and F+I.

`person: ivan | sidorov` reserves `ivan`, `sidorov`, `ivan.sidorov`, `sidorov_ivan`, `isidorov`, `i.sidorov` and `sidorov.i`. Names are compared after the folding every reserved name gets: separators dropped, `0`, `1`, `3`, `4`, `5`, `7` read as `o`, `l`, `e`, `a`, `s`, `t`, `i` as `l` and `rn` as `m`, so `iv4n.sidorov` is reserved too.

A form with an initial counts only when the name is written with one:

- I+F needs a letter first: `isidorov` and `i.sidorov` are reserved, `1sidorov` is not.
- F+I needs a separator and then a letter at the end: `sidorov.i`, `sidorov_i` and `sidorov-i` are reserved, but `sidorovi`, `sidorov1` and `sidorov.1` are not. A family name with one more letter is often a name of its own (`volkova`, `belovs`), and a digit is how a namesake makes a name their own.
- The initial is compared as written: `i` and `l` look alike, but for Igor Zubov `i.zubov` is reserved and `l.zubov`, `lzubov` and `zubov.l` stay free for a namesake whose name starts with L.
- Only `rn` counts as `m`: for Maria Novak, `rn.novak` and `novak.rn` are reserved as well as `m.novak` and `novak.m`.

To keep such a form, list it as a name line.

Every other name stays free, so namesakes and strangers keep theirs: `ivan.sidorov2`, `real.ivan.sidorov`, `iv.sidorov`, `ivan.s`, `siddorov`, `anna.sidorova`. List any other form you want to keep as a name line.

A person with G given names, I different initials and F family names makes 2·G·F + 2·I·F + G + F forms; the office refuses a file whose people make more than 1,000,000 together. Forms are kept as 8-byte hashes, and a check is a few lookups however many people are listed: 2 people with 15 given and 10 family spellings each make under 800 forms, about 6 KB.

## How a listed person gets their own address

The file refuses a listed person their own name as well. To let them register it, run on the office's host when the person is ready to register, with the app at hand:

```bash
postoffice grant-name marta.kolar@example.org
```

Give the link it prints to the person, privately. [Granting an address](registration.md#granting-an-address) explains what the command prints, how long a grant lasts and what the office keeps.
