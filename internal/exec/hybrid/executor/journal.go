package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const maxJournalBytes = 32 << 20
const maxJournalItems = 10000

type Entry struct {
	State      string `json:"state"`
	ResultHash string `json:"result_hash"`
	Body       []byte `json:"body"`
}
type Journal struct {
	mu      sync.Mutex
	root    *os.Root
	lock    *os.File
	entries map[string]Entry
	items   [256]sync.Mutex
}

func OpenJournal(dir string) (*Journal, error) {
	if !filepath.IsAbs(dir) {
		return nil, ErrInvalid
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	j := &Journal{root: root, entries: map[string]Entry{}}
	fail := func(e error) (*Journal, error) { _ = j.Close(); return nil, e }
	if e = safeJournalFile(root, ".lock", true); e != nil {
		return fail(e)
	}
	j.lock, e = root.OpenFile(".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return fail(e)
	}
	if e = syscall.Flock(int(j.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return fail(e)
	}
	if e = safeJournalFile(root, "journal.json", true); e != nil {
		return fail(e)
	}
	f, e := root.Open("journal.json")
	if errors.Is(e, os.ErrNotExist) {
		return j, nil
	}
	if e != nil {
		return fail(e)
	}
	st, e = f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > maxJournalBytes {
		_ = f.Close()
		return fail(ErrInvalid)
	}
	raw := make([]byte, st.Size())
	n, e := f.ReadAt(raw, 0)
	_ = f.Close()
	if e != nil || n != len(raw) {
		return fail(ErrInvalid)
	}
	if exactKeys(raw) != nil || json.Unmarshal(raw, &j.entries) != nil || j.entries == nil || len(j.entries) > maxJournalItems {
		return fail(ErrInvalid)
	}
	var rawEntries map[string]json.RawMessage
	_ = json.Unmarshal(raw, &rawEntries)
	for id, en := range j.entries {
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(rawEntries[id], &fields)
		if len(fields) != 3 || fields["state"] == nil || fields["result_hash"] == nil || fields["body"] == nil {
			return fail(ErrInvalid)
		}
		if !itemPattern.MatchString(id) || !validEntry(en) {
			return fail(ErrInvalid)
		}
	}
	return j, nil
}
func validEntry(en Entry) bool {
	switch en.State {
	case "executing", "unreportable":
		return en.ResultHash == "" && len(en.Body) == 0
	case "ready", "acknowledged", "rejected":
		return len(en.Body) > 0 && len(en.Body) <= MaxResultBytes && en.ResultHash == bodyHash(en.Body) && json.Valid(en.Body)
	default:
		return false
	}
}
func bodyHash(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }
func (j *Journal) lockItem(id string) func() {
	h := sha256.Sum256([]byte(id))
	m := &j.items[int(h[0])]
	m.Lock()
	return m.Unlock
}

func (j *Journal) Get(id string) (Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.root == nil {
		return Entry{}, ErrInvalid
	}
	en := j.entries[id]
	en.Body = append([]byte(nil), en.Body...)
	return en, nil
}
func (j *Journal) Start(id string) error        { return j.set(id, Entry{State: "executing"}) }
func (j *Journal) unreportable(id string) error { return j.set(id, Entry{State: "unreportable"}) }
func (j *Journal) ready(id string, b []byte) error {
	return j.set(id, Entry{State: "ready", ResultHash: bodyHash(b), Body: append([]byte(nil), b...)})
}
func (j *Journal) acknowledged(id string) error { return j.finish(id, "acknowledged") }
func (j *Journal) rejected(id string) error     { return j.finish(id, "rejected") }
func (j *Journal) finish(id, state string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	en := j.entries[id]
	if en.State != "ready" {
		return ErrInvalid
	}
	en.State = state
	return j.save(id, en)
}
func (j *Journal) set(id string, en Entry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.save(id, en)
}
func (j *Journal) save(id string, en Entry) error {
	if j.root == nil || !itemPattern.MatchString(id) || !validEntry(en) {
		return ErrInvalid
	}
	if _, exists := j.entries[id]; !exists && len(j.entries) >= maxJournalItems {
		return ErrInvalid
	}
	old, exists := j.entries[id]
	j.entries[id] = en
	restore := func() {
		if exists {
			j.entries[id] = old
		} else {
			delete(j.entries, id)
		}
	}
	raw, e := json.Marshal(j.entries)
	if e != nil || len(raw) > maxJournalBytes {
		restore()
		return ErrInvalid
	}
	if e = safeJournalFile(j.root, "journal.next", true); e != nil {
		restore()
		return e
	}
	if e = j.root.Remove("journal.next"); e != nil && !errors.Is(e, os.ErrNotExist) {
		restore()
		return e
	}
	f, e := j.root.OpenFile("journal.next", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		restore()
		return e
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = j.root.Rename("journal.next", "journal.json")
	}
	if e == nil {
		var d *os.File
		d, e = j.root.Open(".")
		if e == nil {
			e = d.Sync()
			_ = d.Close()
		}
	}
	if e != nil {
		restore()
	}
	return e
}
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.lock != nil {
		_ = syscall.Flock(int(j.lock.Fd()), syscall.LOCK_UN)
		_ = j.lock.Close()
		j.lock = nil
	}
	if j.root != nil {
		e := j.root.Close()
		j.root = nil
		return e
	}
	return nil
}

func safeJournalFile(root *os.Root, name string, missingOK bool) error {
	st, e := root.Lstat(name)
	if missingOK && errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return ErrInvalid
	}
	return nil
}
