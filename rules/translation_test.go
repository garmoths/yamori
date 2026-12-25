package rules_test

import (
	"os"
	"strings"
	"testing"

	"yamori/internal/sigma"
	"yamori/rules"
)

// The interface shows rule titles in Turkish, so a new rule needs a translation.
func TestEveryTitleIsTranslated(t *testing.T) {
	js, err := os.ReadFile("../web/static/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, r := range e.Rules {
		titles = append(titles, r.Title)
	}
	for _, c := range e.Correlations {
		titles = append(titles, c.Title)
	}
	for _, s := range titles {
		if !strings.Contains(string(js), "'"+s+"': ") {
			t.Errorf("%q has no translation in web/static/i18n.js", s)
		}
	}
}
