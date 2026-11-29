package fleet

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Boxes can keep their encrypted backups here (backup destination "fleet").
// The control plane stores the files as they are: it has no key to open them.

const (
	maxBackup   = 8 << 30
	keepBackups = 7
)

var backupName = regexp.MustCompile(`^enclave-[A-Za-z0-9._-]{1,80}\.ebk$`)

type BackupFile struct {
	Name    string    `json:"name"`
	Bytes   int64     `json:"bytes"`
	Created time.Time `json:"created"`
}

func (s *Server) backupDir(id string) string { return filepath.Join(s.BackupDir, id) }

func (s *Server) Backups(id string) []BackupFile {
	if s.BackupDir == "" || !idRe.MatchString(id) {
		return nil
	}
	m, _ := filepath.Glob(filepath.Join(s.backupDir(id), "*.ebk"))
	var out []BackupFile
	for _, p := range m {
		if st, err := os.Stat(p); err == nil {
			out = append(out, BackupFile{filepath.Base(p), st.Size(), st.ModTime().UTC()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

func (s *Server) putBackup(w http.ResponseWriter, r *http.Request, d *Device) {
	name := r.URL.Query().Get("name")
	if s.BackupDir == "" || !idRe.MatchString(d.ID) || !backupName.MatchString(name) {
		fail(w, http.StatusBadRequest, "bad backup name or backups disabled")
		return
	}
	dir := s.backupDir(d.ID)
	os.MkdirAll(dir, 0o700)
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		fail(w, http.StatusInternalServerError, "backup store")
		return
	}
	defer os.Remove(tmp.Name())
	head := make([]byte, 17)
	n, _ := io.ReadFull(r.Body, head)
	if string(head[:n]) != "ENCLAVE-BACKUP-1\n" {
		tmp.Close()
		fail(w, http.StatusBadRequest, "not an Enclave backup")
		return
	}
	tmp.Write(head)
	size, err := io.Copy(tmp, io.LimitReader(r.Body, maxBackup))
	if err == nil {
		err = tmp.Close()
	}
	if err != nil || size >= maxBackup {
		fail(w, http.StatusBadRequest, "upload failed or too large")
		return
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		fail(w, http.StatusInternalServerError, "backup store")
		return
	}
	bs := s.Backups(d.ID)
	for _, b := range bs[min(len(bs), keepBackups):] {
		os.Remove(filepath.Join(dir, b.Name))
	}
	writeJSON(w, http.StatusOK, map[string]any{"stored": name, "bytes": size + 17})
}

func (s *Server) serveBackup(w http.ResponseWriter, r *http.Request, id, name string) {
	bs := s.Backups(id)
	if len(bs) == 0 {
		fail(w, http.StatusNotFound, "no backups")
		return
	}
	if name == "latest" {
		name = bs[0].Name
	}
	if !backupName.MatchString(name) {
		fail(w, http.StatusNotFound, "no such backup")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	http.ServeFile(w, r, filepath.Join(s.backupDir(id), name))
}

func (s *Server) getBackupDevice(w http.ResponseWriter, r *http.Request, d *Device) {
	s.serveBackup(w, r, d.ID, "latest")
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Backups(r.PathValue("id")))
}

func (s *Server) getBackupAdmin(w http.ResponseWriter, r *http.Request) {
	s.serveBackup(w, r, r.PathValue("id"), r.PathValue("name"))
}
