package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"strconv"
	"strings"
)

const (
	// RedactedValue replaces any JSON field matched by an endpoint's redact_json_paths rules.
	RedactedValue = "[REDACTED]"
	// MaxRedactPaths caps the number of JSONPath rules allowed per endpoint.
	MaxRedactPaths = 50
	// MaxPathLength caps the byte length of a single JSONPath rule.
	MaxPathLength = 256
	// MaxPathSegments caps the number of segments in a single JSONPath rule.
	MaxPathSegments = 32
	// MaxRecursiveSegments caps the number of recursive-descent ("..") operators per rule
	// to prevent exponential combinatorial backtracking bombs.
	MaxRecursiveSegments = 3
	// MaxRecursionDepth bounds traversal depth (especially for recursive descent "$..").
	MaxRecursionDepth = 64
	// MaxVisitSteps bounds total traversal steps per RedactJSON call.
	MaxVisitSteps = 100_000
)

type segmentKind int

const (
	segKey segmentKind = iota
	segIndex
	segWildcard
	segRecursiveKey
	segRecursiveWildcard
)

type segment struct {
	kind  segmentKind
	key   string
	index int
}

type parsedPath struct {
	raw      string
	segments []segment
}

// ValidatePaths validates a slice of JSONPath expressions and enforces MaxRedactPaths.
func ValidatePaths(paths []string) error {
	if len(paths) > MaxRedactPaths {
		return fmt.Errorf("redact_json_paths cannot exceed %d rules", MaxRedactPaths)
	}
	for _, raw := range paths {
		if _, err := parsePath(raw); err != nil {
			return fmt.Errorf("invalid JSONPath %q: %w", raw, err)
		}
	}
	return nil
}

// RedactJSON applies JSONPath redaction rules to rawBody when contentType is JSON.
// It preserves original rawBody byte-for-byte if contentType is not JSON, rawBody is
// not valid JSON, paths is empty, or no configured path matches.
// When at least one field matches, it replaces matched values with "[REDACTED]" and
// re-encodes with SetEscapeHTML(false) and UseNumber() (preserving &, <, >, and large ints).
func RedactJSON(contentType string, rawBody []byte, paths []string) ([]byte, bool) {
	if len(paths) == 0 || len(rawBody) == 0 {
		return rawBody, false
	}
	if !isJSONContentType(contentType) {
		return rawBody, false
	}

	compiled := make([]parsedPath, 0, len(paths))
	for _, raw := range paths {
		p, err := parsePath(raw)
		if err == nil {
			compiled = append(compiled, p)
		}
	}
	if len(compiled) == 0 {
		return rawBody, false
	}

	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return rawBody, false
	}
	// Reject trailing garbage after the root JSON value.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rawBody, false
	}

	modified := false
	steps := MaxVisitSteps
	for _, p := range compiled {
		if steps <= 0 {
			break
		}
		if applyPath(root, p.segments, 0, &steps) {
			modified = true
		}
	}
	if !modified {
		return rawBody, false
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return rawBody, false
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return out, true
}

func isJSONContentType(ct string) bool {
	ct = strings.TrimSpace(ct)
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func parsePath(raw string) (parsedPath, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedPath{}, errors.New("path cannot be empty")
	}
	if len(s) > MaxPathLength {
		return parsedPath{}, fmt.Errorf("path exceeds maximum length of %d bytes", MaxPathLength)
	}
	if s[0] != '$' {
		return parsedPath{}, errors.New("path must start with '$'")
	}

	i := 1
	n := len(s)
	var segs []segment

	for i < n {
		switch s[i] {
		case '.':
			recursive := false
			if i+1 < n && s[i+1] == '.' {
				recursive = true
				i += 2
			} else {
				i++
			}
			if i >= n {
				return parsedPath{}, errors.New("unexpected trailing '.'")
			}

			if s[i] == '[' {
				seg, nextIdx, err := parseBracket(s, i, recursive)
				if err != nil {
					return parsedPath{}, err
				}
				segs = append(segs, seg)
				i = nextIdx
				continue
			}

			if s[i] == '*' {
				if recursive {
					segs = append(segs, segment{kind: segRecursiveWildcard})
				} else {
					segs = append(segs, segment{kind: segWildcard})
				}
				i++
				if i < n && s[i] != '.' && s[i] != '[' {
					return parsedPath{}, fmt.Errorf("unexpected character %q after '*'", s[i])
				}
				continue
			}

			start := i
			for i < n && s[i] != '.' && s[i] != '[' {
				if s[i] == ']' || s[i] == ' ' || s[i] == '\t' {
					return parsedPath{}, fmt.Errorf("invalid character %q in property name", s[i])
				}
				i++
			}
			if i == start {
				return parsedPath{}, errors.New("empty property segment")
			}
			key := s[start:i]
			if recursive {
				segs = append(segs, segment{kind: segRecursiveKey, key: key})
			} else {
				segs = append(segs, segment{kind: segKey, key: key})
			}

		case '[':
			seg, nextIdx, err := parseBracket(s, i, false)
			if err != nil {
				return parsedPath{}, err
			}
			segs = append(segs, seg)
			i = nextIdx

		default:
			return parsedPath{}, fmt.Errorf("expected '.' or '[' at position %d", i)
		}
	}

	if len(segs) == 0 {
		return parsedPath{}, errors.New("path must specify at least one target segment after '$'")
	}
	if len(segs) > MaxPathSegments {
		return parsedPath{}, fmt.Errorf("path cannot exceed %d segments", MaxPathSegments)
	}
	recursiveCount := 0
	for _, seg := range segs {
		if seg.kind == segRecursiveKey || seg.kind == segRecursiveWildcard {
			recursiveCount++
		}
	}
	if recursiveCount > MaxRecursiveSegments {
		return parsedPath{}, fmt.Errorf("path cannot contain more than %d recursive descent ('..') operators", MaxRecursiveSegments)
	}

	return parsedPath{raw: s, segments: segs}, nil
}

func parseBracket(s string, start int, recursive bool) (segment, int, error) {
	n := len(s)
	i := start + 1 // skip '['
	if i >= n {
		return segment{}, 0, errors.New("unclosed '['")
	}

	// Wildcard: [*]
	if s[i] == '*' {
		if i+1 >= n || s[i+1] != ']' {
			return segment{}, 0, errors.New("expected ']' after '*'")
		}
		if recursive {
			return segment{kind: segRecursiveWildcard}, i + 2, nil
		}
		return segment{kind: segWildcard}, i + 2, nil
	}

	// Quoted property: ['foo.bar'] or ["foo.bar"]
	if s[i] == '\'' || s[i] == '"' {
		quote := s[i]
		i++
		var b strings.Builder
		closed := false
		for i < n {
			if s[i] == '\\' && i+1 < n {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if s[i] == quote {
				i++
				closed = true
				break
			}
			b.WriteByte(s[i])
			i++
		}
		if !closed || i >= n || s[i] != ']' {
			return segment{}, 0, errors.New("unterminated quoted bracket segment")
		}
		key := b.String()
		if recursive {
			return segment{kind: segRecursiveKey, key: key}, i + 1, nil
		}
		return segment{kind: segKey, key: key}, i + 1, nil
	}

	// Numeric array index: [0], [1], ...
	if recursive {
		return segment{}, 0, errors.New("recursive descent '..' requires a property name or wildcard")
	}
	closeIdx := strings.IndexByte(s[i:], ']')
	if closeIdx <= 0 {
		return segment{}, 0, errors.New("unclosed or empty bracket index")
	}
	numStr := s[i : i+closeIdx]
	idx, err := strconv.Atoi(numStr)
	if err != nil || idx < 0 {
		return segment{}, 0, fmt.Errorf("invalid array index %q", numStr)
	}
	return segment{kind: segIndex, index: idx}, i + closeIdx + 1, nil
}

func applyPath(node any, segs []segment, depth int, steps *int) bool {
	if len(segs) == 0 || depth > MaxRecursionDepth || node == nil || *steps <= 0 {
		return false
	}
	*steps--

	seg := segs[0]
	rest := segs[1:]
	isLeaf := len(rest) == 0

	switch seg.kind {
	case segKey:
		obj, ok := node.(map[string]any)
		if !ok {
			return false
		}
		val, exists := obj[seg.key]
		if !exists {
			return false
		}
		if isLeaf {
			obj[seg.key] = RedactedValue
			return true
		}
		return applyPath(val, rest, depth+1, steps)

	case segIndex:
		arr, ok := node.([]any)
		if !ok || seg.index < 0 || seg.index >= len(arr) {
			return false
		}
		if isLeaf {
			arr[seg.index] = RedactedValue
			return true
		}
		return applyPath(arr[seg.index], rest, depth+1, steps)

	case segWildcard:
		changed := false
		switch v := node.(type) {
		case []any:
			for idx := range v {
				if *steps <= 0 {
					break
				}
				if isLeaf {
					*steps--
					v[idx] = RedactedValue
					changed = true
				} else if applyPath(v[idx], rest, depth+1, steps) {
					changed = true
				}
			}
		case map[string]any:
			for k, val := range v {
				if *steps <= 0 {
					break
				}
				if isLeaf {
					*steps--
					v[k] = RedactedValue
					changed = true
				} else if applyPath(val, rest, depth+1, steps) {
					changed = true
				}
			}
		}
		return changed

	case segRecursiveKey:
		return applyRecursiveKey(node, seg.key, rest, depth, steps)

	case segRecursiveWildcard:
		return applyRecursiveWildcard(node, rest, depth, steps)
	}

	return false
}

func applyRecursiveKey(node any, key string, rest []segment, depth int, steps *int) bool {
	if depth > MaxRecursionDepth || node == nil || *steps <= 0 {
		return false
	}
	*steps--

	changed := false
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if *steps <= 0 {
				break
			}
			if k == key {
				if len(rest) == 0 {
					v[k] = RedactedValue
					changed = true
					continue
				}
				if applyPath(val, rest, depth+1, steps) {
					changed = true
				}
			}
			// Always continue descending into nested values to redact deeper matches.
			if applyRecursiveKey(val, key, rest, depth+1, steps) {
				changed = true
			}
		}
	case []any:
		for _, elem := range v {
			if *steps <= 0 {
				break
			}
			if applyRecursiveKey(elem, key, rest, depth+1, steps) {
				changed = true
			}
		}
	}
	return changed
}

func applyRecursiveWildcard(node any, rest []segment, depth int, steps *int) bool {
	if depth > MaxRecursionDepth || node == nil || *steps <= 0 {
		return false
	}
	*steps--

	changed := false
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if *steps <= 0 {
				break
			}
			if len(rest) == 0 {
				v[k] = RedactedValue
				changed = true
			} else {
				if applyPath(val, rest, depth+1, steps) {
					changed = true
				}
				if applyRecursiveWildcard(val, rest, depth+1, steps) {
					changed = true
				}
			}
		}
	case []any:
		for idx, elem := range v {
			if *steps <= 0 {
				break
			}
			if len(rest) == 0 {
				v[idx] = RedactedValue
				changed = true
			} else {
				if applyPath(elem, rest, depth+1, steps) {
					changed = true
				}
				if applyRecursiveWildcard(elem, rest, depth+1, steps) {
					changed = true
				}
			}
		}
	}
	return changed
}
