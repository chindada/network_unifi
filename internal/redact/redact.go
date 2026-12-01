// Package redact holds the structured credential scrubber shared by the typed SDK
// (package unifi), snapshot writing and the CLI (package baseline, cmd/unifi).
//
// Design: scrubbing operates on decoded strings and object keys, never on encoded JSON
// text, so JSON escapes such as & or \" cannot hide a credential and the
// replacement text cannot break JSON syntax. It lives in an internal package so that
// unifi can use it without importing baseline (which imports unifi).
package redact

import (
	"bytes"
	"encoding/json"
)

// JSON decodes data (keeping numbers exact), scrubs every string and key, and re-encodes it.
// Example: safe, err := redact.JSON(encoded, client.Scrub).
func JSON(data []byte, scrub func(string) string) ([]byte, error) {
	var tree any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, err
	}
	return json.Marshal(Tree(tree, scrub))
}

// Tree scrubs a decoded JSON tree. Strings and object keys pass through scrub; maps are
// rebuilt, slices are updated in place, and other scalars are returned unchanged.
func Tree(v any, scrub func(string) string) any {
	switch node := v.(type) {
	case string:
		return scrub(node)
	case []any:
		for i, x := range node {
			node[i] = Tree(x, scrub)
		}
	case map[string]any:
		result := make(map[string]any, len(node))
		for k, x := range node {
			result[scrub(k)] = Tree(x, scrub)
		}
		return result
	}
	return v
}
