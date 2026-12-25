// Package event defines the normalized record that flows through Yamori.
package event

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// Limits applied to untrusted input so that a single record cannot exhaust memory.
const (
	MaxDepth  = 16
	MaxFields = 512
)

var (
	ErrTooDeep       = errors.New("event nesting too deep")
	ErrTooManyFields = errors.New("event has too many fields")
)

// LogSource mirrors the Sigma logsource triple and routes events to rules.
type LogSource struct {
	Product  string `json:"product,omitempty" yaml:"product"`
	Service  string `json:"service,omitempty" yaml:"service"`
	Category string `json:"category,omitempty" yaml:"category"`
}

// Event is one normalized log record. Fields is flat: nested input is joined with dots.
type Event struct {
	ID       string         `json:"id"`
	Time     time.Time      `json:"time"`
	Received time.Time      `json:"received"`
	Source   LogSource      `json:"source"`
	Host     string         `json:"host,omitempty"`
	Message  string         `json:"message"`
	Fields   map[string]any `json:"fields"`
}

// NewID returns a random 128-bit identifier.
func NewID() string {
	var b [16]byte
	rand.Read(b[:]) // never fails since Go 1.24
	return hex.EncodeToString(b[:])
}

// Flatten converts decoded JSON into a flat map with dotted keys.
// Scalars become string, bool, int64, float64 or nil; arrays of scalars stay []any.
func Flatten(in map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(in))
	if err := flattenInto(out, "", in, 0); err != nil {
		return nil, err
	}
	return out, nil
}

func flattenInto(out map[string]any, prefix string, v any, depth int) error {
	if depth > MaxDepth {
		return ErrTooDeep
	}
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			if err := flattenInto(out, key, child, depth+1); err != nil {
				return err
			}
		}
		return nil
	case []any:
		list := make([]any, 0, len(t))
		for i, child := range t {
			switch child.(type) {
			case map[string]any, []any:
				if err := flattenInto(out, prefix+"."+strconv.Itoa(i), child, depth+1); err != nil {
					return err
				}
			default:
				list = append(list, scalar(child))
			}
		}
		if len(list) == 0 && len(t) > 0 {
			return nil
		}
		return set(out, prefix, list)
	default:
		return set(out, prefix, scalar(v))
	}
}

func set(out map[string]any, key string, v any) error {
	if len(out) >= MaxFields {
		return ErrTooManyFields
	}
	out[key] = v
	return nil
}

func scalar(v any) any {
	n, ok := v.(json.Number)
	if !ok {
		return v
	}
	if i, err := n.Int64(); err == nil {
		return i
	}
	if f, err := n.Float64(); err == nil {
		return f
	}
	return n.String()
}
