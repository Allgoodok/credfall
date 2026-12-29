package keyfile

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// File is one file and the blocks found in it.
type File struct {
	Path string
	// Aliases are other paths that lead to the same real file.
	Aliases []string
	Mode    fs.FileMode
	Blocks  []Block
}

func (f File) paths() []string { return append([]string{f.Path}, f.Aliases...) }

// Pairing says how a private key was matched to its public half.
type Pairing int

const (
	// PairNone means the public half is unknown.
	PairNone Pairing = iota
	// PairExact means the fingerprint comes from the key file itself.
	PairExact
	// PairGuessed means the fingerprint comes from a .pub file with a
	// matching name. File names can lie.
	PairGuessed
)

// Location is a place where a key was found.
type Location struct {
	Path string
	Line int
}

// NoteKind identifies one fixed remark about a credential.
type NoteKind int

const (
	// NoteLoosePermissions: the file can be read by group or others.
	NoteLoosePermissions NoteKind = iota + 1
	// NotePubMismatch: the .pub file next to the key belongs to another key.
	NotePubMismatch
	// NoteGuessedPair: the fingerprint was taken from the .pub file next to it.
	NoteGuessedPair
	// NoteOpensThisMachine: the key is listed in authorized_keys here.
	NoteOpensThisMachine
	// NoteUnlockedCopy: another copy of a locked key has no passphrase.
	NoteUnlockedCopy
)

// Note is a remark about a credential. Path is set where the remark is about
// a file.
type Note struct {
	Kind NoteKind
	Path string
}

// Credential is one private key, however many files hold it.
type Credential struct {
	KeyType     string
	Fingerprint string
	// Locked is true only if every copy needs a passphrase.
	Locked    bool
	Format    string
	Pairing   Pairing
	Locations []Location
	// Cert is set when a certificate for this key was found.
	Cert  *CertInfo
	Notes []Note
}

// Unread is a key header that could not be read.
type Unread struct {
	Location
	Problem string
}

// Result is what a set of files holds.
type Result struct {
	Credentials []Credential
	// Hardware lists handles for hardware keys. They are not credentials.
	Hardware   []Location
	Unreadable []Unread
	// PublicKeys counts public keys and certificates. They are ignored as
	// findings and used only as evidence.
	PublicKeys int
	// KnownHosts counts entries in known_hosts files.
	KnownHosts int
}

// Pair turns classified files into credentials. The same private key in two
// files is one credential with two locations.
func Pair(files []File) Result {
	var res Result

	// Public material first. It is never a finding, but it tells us which
	// private key fits which door.
	pubByPath := map[string][]Block{}
	authorized := map[string]bool{}
	certs := map[string]*CertInfo{}
	for _, f := range files {
		base := filepath.Base(f.Path)
		for _, b := range f.Blocks {
			if !b.Class.IsPublic() {
				continue
			}
			if strings.HasPrefix(base, "known_hosts") {
				res.KnownHosts++
				continue
			}
			res.PublicKeys++
			if b.Fingerprint == "" {
				continue
			}
			if strings.HasPrefix(base, "authorized_keys") {
				authorized[b.Fingerprint] = true
			}
			if b.Class == SSHCertificate && b.Cert != nil && certs[b.Fingerprint] == nil {
				certs[b.Fingerprint] = b.Cert
			}
			if b.Class == Public {
				for _, p := range f.paths() {
					pubByPath[p] = append(pubByPath[p], b)
				}
			}
		}
	}

	byKey := map[string]*Credential{}
	var order []string
	for _, f := range files {
		for _, b := range f.Blocks {
			loc := Location{Path: f.Path, Line: b.Line}
			switch b.Class {
			case HardwareHandle:
				res.Hardware = append(res.Hardware, loc)
				continue
			case Unreadable:
				res.Unreadable = append(res.Unreadable, Unread{Location: loc, Problem: b.Problem})
				continue
			case Private, PrivateLocked:
			default:
				continue
			}

			fp, keyType, pairing := b.Fingerprint, b.KeyType, PairExact
			var notes []Note
			if fp == "" {
				pairing = PairNone
				for _, p := range f.paths() {
					if pubs := pubByPath[p+".pub"]; len(pubs) == 1 {
						fp, pairing = pubs[0].Fingerprint, PairGuessed
						keyType = pubs[0].KeyType
						notes = append(notes, Note{Kind: NoteGuessedPair, Path: p + ".pub"})
						break
					}
				}
			} else {
				for _, p := range f.paths() {
					pubs := pubByPath[p+".pub"]
					if len(pubs) == 0 {
						continue
					}
					match := false
					for _, pub := range pubs {
						match = match || pub.Fingerprint == fp
					}
					if !match {
						notes = append(notes, Note{Kind: NotePubMismatch, Path: p + ".pub"})
					}
				}
			}
			if f.Mode.Perm()&0o077 != 0 {
				notes = append(notes, Note{Kind: NoteLoosePermissions, Path: f.Path})
			}

			// Only a fingerprint read from the key itself may merge two files
			// into one credential. A guess must not.
			key := "fp:" + fp
			if pairing != PairExact {
				key = "at:" + f.Path + ":" + strconv.Itoa(b.Line)
			}
			c := byKey[key]
			if c == nil {
				c = &Credential{
					KeyType:     keyType,
					Fingerprint: fp,
					Locked:      b.Class == PrivateLocked,
					Format:      b.Format,
					Pairing:     pairing,
				}
				byKey[key] = c
				order = append(order, key)
			} else if c.Locked != (b.Class == PrivateLocked) {
				c.Locked = false
				unlocked := f.Path
				if b.Class == PrivateLocked {
					unlocked = c.Locations[0].Path
				}
				c.Notes = append(c.Notes, Note{Kind: NoteUnlockedCopy, Path: unlocked})
			}
			for _, p := range f.paths() {
				c.Locations = append(c.Locations, Location{Path: p, Line: b.Line})
			}
			c.Notes = append(c.Notes, notes...)
		}
	}

	for _, key := range order {
		c := byKey[key]
		if c.Fingerprint != "" {
			if authorized[c.Fingerprint] {
				c.Notes = append(c.Notes, Note{Kind: NoteOpensThisMachine})
			}
			c.Cert = certs[c.Fingerprint]
		}
		sort.SliceStable(c.Locations, func(i, j int) bool { return c.Locations[i].Path < c.Locations[j].Path })
		res.Credentials = append(res.Credentials, *c)
	}
	sort.SliceStable(res.Credentials, func(i, j int) bool {
		return res.Credentials[i].Locations[0].Path < res.Credentials[j].Locations[0].Path
	})
	return res
}
