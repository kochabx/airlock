package ingress

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"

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
	Metadata artifact
	Arrays   map[string]artifactArray
}

func encodeIndexedArtifact(raw []byte, a artifact) []byte {
	// Index the original artifact bytes so all pointer queries can still fall back
	// to the original representation without reconstructing the document.
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.ReadToken(); err != nil {
		return raw
	}
	arrays := map[string]artifactArray{}
	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil {
			return raw
		}
		if key.String() == "data" {
			if !indexArtifactValue(dec, "", arrays) {
				return raw
			}
			break
		}
		if _, err := dec.ReadValue(); err != nil {
			return raw
		}
	}
	if len(arrays) == 0 {
		return raw
	}
	a.Data = nil
	metadata, err := json.Marshal(artifactIndex{Metadata: a, Arrays: arrays})
	if err != nil || artifactHeaderSize+len(metadata)+len(raw) > broker.MaxArtifactBytes {
		return raw
	}
	// The index precedes the original fields. Older readers ignore both
	// added fields and can still decode the complete artifact.
	out := fmt.Appendf(nil, `%s%08x","_metadata":`, artifactIndexMagic, len(metadata))
	out = append(out, metadata...)
	out = append(out, ',')
	return append(out, raw[1:]...)
}

func indexArtifactValue(dec *jsontext.Decoder, path string, arrays map[string]artifactArray) bool {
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
			part := strings.ReplaceAll(strings.ReplaceAll(key.String(), "~", "~0"), "/", "~1")
			if !indexArtifactValue(dec, path+"/"+part, arrays) {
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
			arrays[path] = index
		}
	default:
		_, err := dec.ReadValue()
		return err == nil
	}
	_, err := dec.ReadToken()
	return err == nil
}

func loadArtifactMetadata(ctx context.Context, store broker.SessionStore, id, owner string) (artifactIndex, int, error) {
	var index artifactIndex
	if ranged, ok := store.(artifactRangeStore); ok {
		header, err := ranged.LoadArtifactRange(ctx, id, owner, 0, artifactHeaderSize)
		if err != nil {
			return index, 0, err
		}
		if bytes.HasPrefix(header, []byte(artifactIndexMagic)) {
			if len(header) != artifactHeaderSize {
				return index, 0, broker.ErrArtifactGone
			}
			size, parseErr := strconv.ParseUint(string(header[len(artifactIndexMagic):len(artifactIndexMagic)+8]), 16, 32)
			if parseErr != nil || size == 0 || size > uint64(broker.MaxArtifactBytes-artifactHeaderSize) {
				return index, 0, broker.ErrArtifactGone
			}
			end := artifactHeaderSize + int(size)
			metadata, err := ranged.LoadArtifactRange(ctx, id, owner, artifactHeaderSize, end)
			if err != nil {
				return index, 0, err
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
