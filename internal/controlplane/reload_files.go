package controlplane

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/fsnotify/fsnotify"
)

type fileRead struct {
	raw []byte
	err error
	sum string
}

type reloadFiles struct {
	cached map[string]fileRead
	used   map[string]string
}

type reloadFilesKey struct{}

func readConfigFile(path string) fileRead {
	raw, err := readStableFile(path)
	result := fileRead{raw: raw, err: err}
	if err == nil {
		result.sum = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	return result
}

func readStableFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("configuration file %s changed while being read", path)
	}
	return raw, nil
}

func ReadFile(ctx context.Context, path string) ([]byte, error) {
	if reads, ok := ctx.Value(reloadFilesKey{}).(*reloadFiles); ok {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		path = absolute
		r, ok := reads.cached[path]
		if !ok {
			r = readConfigFile(path)
			reads.cached[path] = r
		}
		if r.err == nil {
			reads.used[path] = r.sum
		}
		return r.raw, r.err
	}
	return readRooted(path)
}

func readRooted(file string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(file))
}

// WatchFiles uses directory notifications so atomic saves and ConfigMap
// symlink replacements are visible even when the file inode changes.
func (p *Plane[T]) WatchFiles(ctx context.Context, files func() []string, trees []string, request func()) {
	p.watchFiles(ctx, files, trees, false, request)
}

// WatchFilesAndRequest also submits the initial work after installing the watches.
func (p *Plane[T]) WatchFilesAndRequest(ctx context.Context, files func() []string, trees []string, request func()) {
	p.watchFiles(ctx, files, trees, true, request)
}

func (p *Plane[T]) watchFiles(ctx context.Context, files func() []string, trees []string, initial bool, request func()) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		p.Logger.Error("configuration file watcher unavailable", "error", err)
		return
	}
	defer watcher.Close()

	var paths, resolved map[string]bool
	var last map[string]fileRead
	watch := func() {
		paths, resolved = updateFileWatches(watcher, p.Logger, files(), trees)
	}
	scan := func() {
		watch()
		applied := p.appliedFileHashes.Load()
		current := make(map[string]fileRead, len(paths))
		changed := last != nil && len(paths) != len(last)
		for path := range paths {
			r := readConfigFile(path)
			current[path] = r
			if last == nil && applied != nil && (*applied)[path] != "" && (*applied)[path] != r.sum {
				changed = true
			}
			if prev, ok := last[path]; last != nil && (!ok || prev.sum != r.sum || (prev.err == nil) != (r.err == nil)) {
				changed = true
			}
		}
		last = current
		if !changed {
			return
		}
		if applied != nil && len(current) > 0 {
			matches := true
			for path, read := range current {
				if read.err != nil || (*applied)[path] != read.sum {
					matches = false
					break
				}
			}
			if matches {
				return
			}
		}
		p.fileReads.Store(&current)
		request()
	}
	// Register watches before taking the baseline so edits during the
	// initial read are also delivered as events.
	scan()
	if initial {
		request()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.fileWatchWake:
			scan()
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			p.Logger.Warn("configuration watcher error; checking inputs", "error", err)
			scan()
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			path := filepath.Clean(event.Name)
			if paths[path] || resolved[path] || filepath.Base(path) == "..data" ||
				watchPathRelevant(path, paths, trees) {
				scan()
			}
		}
	}
}

func updateFileWatches(watcher *fsnotify.Watcher, logger *slog.Logger, files, trees []string) (map[string]bool, map[string]bool) {
	paths, resolved := map[string]bool{}, map[string]bool{}
	dirs := map[string]bool{}
	for _, path := range files {
		if path == "" {
			continue
		}
		path = filepath.Clean(path)
		paths[path] = true
		dirs[existingDir(filepath.Dir(path))] = true
		if target, err := filepath.EvalSymlinks(path); err == nil && target != path {
			resolved[target] = true
			dirs[existingDir(filepath.Dir(target))] = true
		}
	}
	for _, tree := range trees {
		if tree == "" {
			continue
		}
		dirs[existingDir(tree)] = true
		dirs[existingDir(filepath.Dir(tree))] = true
		_ = filepath.WalkDir(tree, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if path != tree && strings.HasPrefix(entry.Name(), ".") {
					return filepath.SkipDir
				}
				dirs[path] = true
			}
			return nil
		})
	}
	watching := map[string]bool{}
	for _, dir := range watcher.WatchList() {
		watching[dir] = true
	}
	for dir := range dirs {
		if dir == "" || watching[dir] {
			continue
		}
		if err := watcher.Add(dir); err != nil {
			logger.Warn("cannot watch configuration directory", "directory", dir, "error", err)
		}
	}
	for dir := range watching {
		if !dirs[dir] {
			_ = watcher.Remove(dir)
		}
	}
	return paths, resolved
}

func existingDir(dir string) string {
	for {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func watchPathRelevant(path string, paths map[string]bool, trees []string) bool {
	prefix := path + string(filepath.Separator)
	for file := range paths {
		if strings.HasPrefix(file, prefix) {
			return true
		}
	}
	for _, tree := range trees {
		if tree != "" && (path == tree || strings.HasPrefix(tree, prefix) ||
			strings.HasPrefix(path, tree+string(filepath.Separator))) {
			return true
		}
	}
	return false
}

func copyFileHashes(ctx context.Context) map[string]string {
	reads, _ := ctx.Value(reloadFilesKey{}).(*reloadFiles)
	if reads == nil {
		return nil
	}
	return maps.Clone(reads.used)
}

func WithFileReads(ctx context.Context) context.Context {
	if _, ok := ctx.Value(reloadFilesKey{}).(*reloadFiles); ok {
		return ctx
	}
	return context.WithValue(ctx, reloadFilesKey{}, &reloadFiles{cached: map[string]fileRead{}, used: map[string]string{}})
}

func FileDigest(ctx context.Context, path string) string {
	if reads, ok := ctx.Value(reloadFilesKey{}).(*reloadFiles); ok {
		abs, err := filepath.Abs(path)
		if err != nil {
			abs = filepath.Clean(path)
		}
		return reads.used[abs]
	}
	return ""
}
