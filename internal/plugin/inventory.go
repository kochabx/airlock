package plugin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

type Installed struct {
	Name    string
	Kind    string
	Enabled bool
}

// ListInstalled reads local manifests without starting plugins or resolving grants.
func ListInstalled(cfg Settings) ([]Installed, error) {
	root, err := os.OpenRoot(cfg.Directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()

	directories, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	var installed []Installed
	for _, entry := range directories {
		name := entry.Name()
		if !entry.IsDir() || !identifier.MatchString(name) {
			continue
		}
		data, err := root.ReadFile(filepath.Join(name, "plugin.yaml"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", name, err)
		}
		manifest, err := decodeManifest(data, name, cfg.Decode)
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", name, err)
		}
		installed = append(
			installed,
			Installed{Name: name, Kind: manifest.Metadata.Kind, Enabled: slices.Contains(cfg.Enabled, name)},
		)
	}
	return installed, nil
}
