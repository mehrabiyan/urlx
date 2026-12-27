package server

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/http"
	"text/template"
)

// The API reference is one Markdown document filled in with this server's own
// address and limits. The admin panel renders it and API clients, AI agents
// included, can fetch it as is, so there is a single text to keep correct.
//
//go:embed api_docs.md
var apiDocsSource string

var apiDocsTemplate = template.Must(template.New("api_docs").Parse(apiDocsSource))

func (y *Server) apiDocs(w http.ResponseWriter, r *http.Request) {
	expiration, example := y.expirationDocs()
	data := map[string]any{
		"BaseURL":           y.requestOrigin(r),
		"LinkURL":           y.linkOrigin(r),
		"ReadOnly":          y.ReadOnly,
		"Uploads":           !y.DisableUpload,
		"ForceOneTime":      y.ForceOneTimeSecrets,
		"MaxLength":         y.MaxLength,
		"MaxFileSize":       "",
		"Expiration":        expiration,
		"ExampleExpiration": example,
	}
	if limit := y.effectiveMaxFileSize(); limit > 0 {
		data["MaxFileSize"] = FormatSize(limit)
	}
	var doc bytes.Buffer
	if err := apiDocsTemplate.Execute(&doc, data); err != nil {
		y.apiFailure(w, "render documentation", err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = doc.WriteTo(w)
}

// expirationDocs describes the lifetimes this server accepts and picks one
// that is valid in the examples.
func (y *Server) expirationDocs() (text string, example int32) {
	const hour = 3600
	switch {
	case y.ForceExpiration != "":
		forced := expirationInSeconds(y.ForceExpiration)
		return fmt.Sprintf("must be `%d` on this server", forced), forced
	case y.AllowCustomExpiration:
		return fmt.Sprintf("any value from `%d` to `%d`", y.MinExpiration, y.MaxExpiration),
			min(max(hour, y.MinExpiration), y.MaxExpiration)
	default:
		return "`3600` (1 hour), `86400` (1 day) or `604800` (1 week)", hour
	}
}
