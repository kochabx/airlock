package mcp

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
)

const (
	artifactIndexMagic = `{"_index_v1":"`
	artifactHeaderSize = len(artifactIndexMagic) + len(`00000000","_metadata":`)
	artifactBlockRows  = 16
)

type artifactRangeStore interface {
	LoadArtifactRange(context.Context, string, string, int, int) ([]byte, error)
}

type artifactArray struct {
	Count  int
	Bounds []int // Start of each block, followed by the end of the last element.
}

type artifactIndex struct {
	Metadata  artifact
	Arrays    map[string]artifactArray
	Structure *artifactStructure `json:",omitempty"`
}

const (
	artifactStructureKeys     = 32
	artifactStructureKeyBytes = 64
	artifactStructureArrays   = 16
	// artifactStructureScan bounds the arrays remembered while scanning.
	artifactStructureScan = 256
)

// artifactArrayRef names an array reachable from the root through objects.
type artifactArrayRef struct {
	Pointer string `json:"pointer"`
	Count   int    `json:"count"`
}

// artifactStructure guides pointer selection: the root type, the top-level
// keys of an object root, the largest arrays, and the length of an array or
// text root. Lists are capped; truncated reports that entries were left out.
type artifactStructure struct {
	Type      string             `json:"type"`
	Total     int                `json:"total,omitempty"`
	Keys      []string           `json:"keys,omitempty"`
	Arrays    []artifactArrayRef `json:"arrays,omitempty"`
	Truncated bool               `json:"truncated,omitempty"`
}

// encodeIndexedArtifact prefixes raw with its block index and structure
// summary when they fit the storage limit.
func encodeIndexedArtifact(raw []byte, a artifact, arrays map[string]artifactArray, structure artifactStructure) []byte {
	a.Data = nil
	metadata, err := json.Marshal(artifactIndex{Metadata: a, Arrays: arrays, Structure: &structure})
	if err != nil || artifactHeaderSize+len(metadata)+len(raw) > broker.MaxArtifactBytes {
		return raw
	}
	// The index precedes the original fields. Older readers ignore both
	// added fields and can still decode the complete artifact.
	out := make([]byte, 0, artifactHeaderSize+len(metadata)+len(raw))
	out = fmt.Appendf(out, `%s%08x","_metadata":`, artifactIndexMagic, len(metadata))
	out = append(out, metadata...)
	out = append(out, ',')
	return append(out, raw[1:]...)
}

type artifactIndexer struct {
	arrays    map[string]artifactArray
	found     []artifactArrayRef
	structure artifactStructure
}

// indexArtifact scans an encoded artifact and returns the block index and
// structure summary of its data. Block offsets are relative to raw, so the
// original representation stays readable by byte range.
func indexArtifact(raw []byte) (map[string]artifactArray, artifactStructure, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	ix := artifactIndexer{arrays: map[string]artifactArray{}}
	if _, err := dec.ReadToken(); err != nil {
		return nil, ix.structure, false
	}
	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil {
			return nil, ix.structure, false
		}
		if key.String() == "data" {
			if !ix.root(dec) {
				return nil, ix.structure, false
			}
			break
		}
		if _, err := dec.ReadValue(); err != nil {
			return nil, ix.structure, false
		}
	}
	// Larger arrays first; ties keep document order.
	slices.SortStableFunc(ix.found, func(a, b artifactArrayRef) int { return b.Count - a.Count })
	if len(ix.found) > artifactStructureArrays {
		ix.found = ix.found[:artifactStructureArrays]
		ix.structure.Truncated = true
	}
	ix.structure.Arrays = ix.found
	slices.Sort(ix.structure.Keys)
	return ix.arrays, ix.structure, true
}

// artifactStructureOf summarizes artifact data stored without an index.
func artifactStructureOf(data any) (artifactStructure, bool) {
	raw, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return artifactStructure{}, false
	}
	_, structure, ok := indexArtifact(raw)
	return structure, ok
}

func (ix *artifactIndexer) root(dec *jsontext.Decoder) bool {
	switch dec.PeekKind() {
	case '{':
		ix.structure.Type = "object"
	case '[':
		ix.structure.Type = "array"
	case '"':
		ix.structure.Type = "string"
		token, err := dec.ReadToken()
		if err != nil {
			return false
		}
		ix.structure.Total = utf8.RuneCountInString(token.String())
		return true
	case 't', 'f':
		ix.structure.Type = "boolean"
	case '0':
		ix.structure.Type = "number"
	default:
		ix.structure.Type = "null"
	}
	return ix.value(dec, "")
}

func (ix *artifactIndexer) value(dec *jsontext.Decoder, path string) bool {
	if len(path) > 512 {
		_, err := dec.ReadValue()
		return err == nil
	}
	switch dec.PeekKind() {
	case '{':
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		for dec.PeekKind() != '}' {
			key, err := dec.ReadToken()
			if err != nil {
				return false
			}
			name := key.String()
			if path == "" {
				if len(ix.structure.Keys) < artifactStructureKeys && len(name) <= artifactStructureKeyBytes {
					ix.structure.Keys = append(ix.structure.Keys, name)
				} else {
					ix.structure.Truncated = true
				}
			}
			part := strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
			if !ix.value(dec, path+"/"+part) {
				return false
			}
		}
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		var index artifactArray
		for dec.PeekKind() != ']' {
			if index.Count%artifactBlockRows == 0 {
				index.Bounds = append(index.Bounds, int(dec.InputOffset()))
			}
			if _, err := dec.ReadValue(); err != nil {
				return false
			}
			index.Count++
		}
		if index.Count >= artifactBlockRows {
			index.Bounds = append(index.Bounds, int(dec.InputOffset()))
			ix.arrays[path] = index
		}
		if path == "" {
			ix.structure.Total = index.Count
		}
		if len(ix.found) < artifactStructureScan {
			ix.found = append(ix.found, artifactArrayRef{Pointer: path, Count: index.Count})
		} else {
			ix.structure.Truncated = true
		}
	default:
		_, err := dec.ReadValue()
		return err == nil
	}
	_, err := dec.ReadToken()
	return err == nil
}

// hint lists the available pointers for error recovery.
func (st artifactStructure) hint() string {
	var b strings.Builder
	if len(st.Arrays) > 0 {
		b.WriteString(" Arrays:")
		for i, a := range st.Arrays {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, " %q (%d items)", a.Pointer, a.Count)
		}
		b.WriteByte('.')
	}
	if len(st.Keys) > 0 {
		b.WriteString(" Top-level keys:")
		for i, k := range st.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, " %q", k)
		}
		b.WriteByte('.')
	}
	if st.Type == "string" {
		fmt.Fprintf(&b, " The artifact is text of %d characters; read it with pointer \"\" and offset.", st.Total)
	}
	if st.Truncated {
		b.WriteString(" Lists are truncated; use operation \"inspect\" on a narrower pointer.")
	}
	return b.String()
}

const artifactHeaderProbeSize = 8192

func loadArtifactMetadata(ctx context.Context, store broker.SessionStore, id, owner string) (artifactIndex, int, error) {
	var index artifactIndex
	if ranged, ok := store.(artifactRangeStore); ok {
		probe, err := ranged.LoadArtifactRange(ctx, id, owner, 0, artifactHeaderProbeSize)
		if err != nil {
			return index, 0, err
		}
		if bytes.HasPrefix(probe, []byte(artifactIndexMagic)) {
			if len(probe) < artifactHeaderSize {
				return index, 0, broker.ErrArtifactGone
			}
			size, parseErr := strconv.ParseUint(string(probe[len(artifactIndexMagic):len(artifactIndexMagic)+8]), 16, 32)
			if parseErr != nil || size == 0 || size > uint64(broker.MaxArtifactBytes-artifactHeaderSize) {
				return index, 0, broker.ErrArtifactGone
			}
			end := artifactHeaderSize + int(size)
			var metadata []byte
			if end <= len(probe) {
				metadata = probe[artifactHeaderSize:end]
			} else {
				rest, err := ranged.LoadArtifactRange(ctx, id, owner, len(probe), end)
				if err != nil {
					return index, 0, err
				}
				metadata = make([]byte, 0, int(size))
				metadata = append(metadata, probe[artifactHeaderSize:]...)
				metadata = append(metadata, rest...)
			}
			return index, end, json.Unmarshal(metadata, &index, broker.PreserveJSONNumbers)
		}
	}
	raw, err := store.LoadArtifact(ctx, id, owner)
	if err != nil {
		return index, 0, err
	}
	err = json.Unmarshal(raw, &index.Metadata, broker.PreserveJSONNumbers)
	return index, 0, err
}

func (a artifactArray) read(ctx context.Context, store artifactRangeStore, id, owner string, base, offset, limit int) ([]any, error) {
	start := min(offset, a.Count)
	end := min(start+limit, a.Count)
	if start == end {
		return []any{}, nil
	}
	firstBlock := start / artifactBlockRows
	lastBlock := (end-1)/artifactBlockRows + 1
	raw, err := store.LoadArtifactRange(ctx, id, owner, base+a.Bounds[firstBlock], base+a.Bounds[lastBlock])
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	raw = bytes.TrimPrefix(raw, []byte(","))
	jsonArray := append([]byte{'['}, raw...)
	jsonArray = append(jsonArray, ']')
	var rows []any
	if err := json.Unmarshal(jsonArray, &rows, broker.PreserveJSONNumbers); err != nil {
		return nil, err
	}
	relative := start - firstBlock*artifactBlockRows
	if relative+end-start > len(rows) {
		return nil, broker.ErrArtifactGone
	}
	return rows[relative : relative+end-start], nil
}
