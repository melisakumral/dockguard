package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// ParseJSON reads a JSON compose file into the same Node tree as YAML,
// keeping the line each value starts on.
func ParseJSON(src []byte) (*Node, error) {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	j := &jsonReader{dec: dec, src: src}
	n, err := j.value()
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("line %d: trailing data after the JSON document", j.lineAt(dec.InputOffset()))
	}
	return n, nil
}

type jsonReader struct {
	dec *json.Decoder
	src []byte
}

// lineAt converts a byte offset to a 1-based line number.
func (j *jsonReader) lineAt(off int64) int {
	if off > int64(len(j.src)) {
		off = int64(len(j.src))
	}
	return bytes.Count(j.src[:off], []byte("\n")) + 1
}

// tokenLine is the line of the token that ends at the decoder's offset.
func (j *jsonReader) tokenLine() int {
	off := j.dec.InputOffset()
	// Step back over the token itself so a value ending a line counts there.
	for off > 0 && (j.src[off-1] == ' ' || j.src[off-1] == '\n' || j.src[off-1] == '\r' || j.src[off-1] == '\t') {
		off--
	}
	return j.lineAt(off)
}

func (j *jsonReader) value() (*Node, error) {
	tok, err := j.dec.Token()
	if err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	line := j.tokenLine()
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &Node{Kind: Map, Line: line}
			for j.dec.More() {
				kt, err := j.dec.Token()
				if err != nil {
					return nil, fmt.Errorf("json: %w", err)
				}
				key, _ := kt.(string)
				kline := j.tokenLine()
				v, err := j.value()
				if err != nil {
					return nil, err
				}
				n.set(key, v, kline)
			}
			_, err := j.dec.Token() // }
			return n, err
		case '[':
			n := &Node{Kind: Seq, Line: line}
			for j.dec.More() {
				v, err := j.value()
				if err != nil {
					return nil, err
				}
				n.Items = append(n.Items, v)
			}
			_, err := j.dec.Token() // ]
			return n, err
		}
	case string:
		return &Node{Kind: Scalar, Value: t, Quoted: true, Line: line}, nil
	case json.Number:
		return &Node{Kind: Scalar, Value: t.String(), Line: line}, nil
	case bool:
		return &Node{Kind: Scalar, Value: strconv.FormatBool(t), Line: line}, nil
	case nil:
		return &Node{Kind: Null, Line: line}, nil
	}
	return nil, fmt.Errorf("json: unexpected token %v", tok)
}
