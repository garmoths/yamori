package sigma

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Correlation is a compiled Sigma correlation rule: it fires on groups of rule matches.
type Correlation struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Name        string        `json:"name,omitempty"`
	Description string        `json:"description,omitempty"`
	Level       string        `json:"level"`
	Tags        []string      `json:"tags,omitempty"`
	Type        string        `json:"type"`
	Refs        []string      `json:"refs"`
	RuleIDs     []string      `json:"rule_ids"`
	GroupBy     []string      `json:"group_by"`
	Timespan    time.Duration `json:"timespan"`
	Field       string        `json:"field,omitempty"`
	Threshold   int           `json:"threshold"`
	Generate    bool          `json:"generate"` // referenced rules also alert on their own
	Source      string        `json:"source"`
	Pack        string        `json:"pack,omitempty"`
	Text        string        `json:"-"`
}

const (
	EventCount      = "event_count"
	ValueCount      = "value_count"
	Temporal        = "temporal"
	TemporalOrdered = "temporal_ordered"

	maxThreshold = 10000
	maxTimespan  = 7 * 24 * time.Hour
)

func compileCorrelation(doc *yaml.Node) (*Correlation, error) {
	var raw struct {
		ID          string   `yaml:"id"`
		Title       string   `yaml:"title"`
		Name        string   `yaml:"name"`
		Description string   `yaml:"description"`
		Level       string   `yaml:"level"`
		Tags        []string `yaml:"tags"`
		Correlation struct {
			Type      string         `yaml:"type"`
			Rules     []string       `yaml:"rules"`
			GroupBy   []string       `yaml:"group-by"`
			Timespan  string         `yaml:"timespan"`
			Condition map[string]any `yaml:"condition"`
			Generate  bool           `yaml:"generate"`
		} `yaml:"correlation"`
	}
	if err := doc.Decode(&raw); err != nil {
		return nil, err
	}
	if raw.Title == "" || raw.ID == "" {
		return nil, errors.New("title and id are required")
	}
	if raw.Level == "" {
		raw.Level = "medium"
	}
	if !validLevel(raw.Level) {
		return nil, fmt.Errorf("invalid level %q", raw.Level)
	}
	rc := raw.Correlation
	c := &Correlation{ID: raw.ID, Title: raw.Title, Name: raw.Name, Description: strings.TrimSpace(raw.Description), Level: raw.Level,
		Tags: canonicalTags(raw.Tags), Type: rc.Type, Refs: rc.Rules, GroupBy: rc.GroupBy, Generate: rc.Generate}
	if len(c.Refs) == 0 {
		return nil, errors.New("correlation lists no rules")
	}
	var err error
	if c.Timespan, err = parseTimespan(rc.Timespan); err != nil {
		return nil, err
	}
	switch c.Type {
	case EventCount, ValueCount:
		for k, v := range rc.Condition {
			switch k {
			case "field":
				c.Field, _ = v.(string)
			case "gte", "gt":
				n, ok := v.(int)
				if !ok {
					return nil, fmt.Errorf("condition %s must be an integer", k)
				}
				if k == "gt" {
					n++
				}
				c.Threshold = n
			default:
				return nil, fmt.Errorf("unsupported correlation condition %q", k)
			}
		}
		if c.Threshold < 1 || c.Threshold > maxThreshold {
			return nil, fmt.Errorf("threshold must be between 1 and %d", maxThreshold)
		}
		if c.Type == ValueCount && c.Field == "" {
			return nil, errors.New("value_count needs condition.field")
		}
	case Temporal, TemporalOrdered:
		if len(c.Refs) < 2 {
			return nil, errors.New("temporal correlation needs at least two rules")
		}
		if len(rc.Condition) > 0 {
			return nil, errors.New("temporal correlation takes no condition")
		}
		c.Threshold = len(c.Refs)
	default:
		return nil, fmt.Errorf("unsupported correlation type %q", c.Type)
	}
	return c, nil
}

func parseTimespan(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid timespan %q", s)
	}
	unit, ok := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	n, err := strconv.Atoi(s[:len(s)-1])
	if !ok || err != nil || n < 1 || n > int(maxTimespan/unit) {
		return 0, fmt.Errorf("invalid timespan %q", s)
	}
	return time.Duration(n) * unit, nil
}
