package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Favorites are the resources an engineer pins, stored per user as a JSON
// list of "account/resource" keys in <home>/favorites.json.
type Favorites struct {
	Path string
	mu   sync.Mutex
}

var favKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}$`)

// Load returns the saved favorites, or an empty list.
func (f *Favorites) Load() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	var favs []string
	if err := json.Unmarshal(data, &favs); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	if favs == nil {
		favs = []string{}
	}
	return favs, nil
}

// Save replaces the favorites.
func (f *Favorites) Save(favs []string) error {
	if len(favs) > 500 {
		return errors.New("too many favorites")
	}
	seen := map[string]bool{}
	clean := []string{}
	for _, k := range favs {
		if !favKeyRe.MatchString(k) {
			return fmt.Errorf("invalid favorite %q", k)
		}
		if !seen[k] {
			seen[k] = true
			clean = append(clean, k)
		}
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}
