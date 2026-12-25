package plugin

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	directories, err := directory.ReadDir(maxArtifactEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(directories) > maxArtifactEntries {
		return nil, errors.New("too many plugin directory entries")
	}
	slices.SortFunc(directories, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	var installed []Installed
	for _, entry := range directories {
		name := entry.Name()
		if !entry.IsDir() || !identifier.MatchString(name) {
			continue
		}
		unlock, err := lockPlugin(root, name)
		if err != nil {
			return nil, err
		}
		data, err := readPluginFile(root, filepath.Join(name, "plugin.yaml"), maxManifestBytes)
		unlock()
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
