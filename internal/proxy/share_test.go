package proxy

import (
	"net/http/httptest"
	"testing"
)

func TestShareSubresource(t *testing.T) {
	cases := []struct {
		name   string
		method string
		dest   string
		mode   string
		accept string
		want   bool
	}{
		{"stylesheet from a cdn", "GET", "style", "", "", true},
		{"script from a cdn", "GET", "script", "", "", true},
		{"image from a cdn", "GET", "image", "", "", true},
		{"hls segment", "GET", "empty", "cors", "*/*", true},
		{"document navigation", "GET", "document", "navigate", "text/html", false},
		{"iframe navigation", "GET", "iframe", "navigate", "", false},
		{"navigation without dest", "GET", "", "navigate", "text/html", false},
		{"plain get without hints", "GET", "", "", "", false},
		{"html accept without dest", "GET", "", "", "text/html,*/*", false},
		{"write request", "POST", "empty", "cors", "*/*", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "http://example.com/x", nil)
		if tc.dest != "" {
			r.Header.Set(headerFetchDest, tc.dest)
		}
		if tc.mode != "" {
			r.Header.Set(headerFetchMode, tc.mode)
		}
		if tc.accept != "" {
			r.Header.Set("Accept", tc.accept)
		}
		if got := shareSubresource(r); got != tc.want {
			t.Errorf("%s: shareSubresource = %v, want %v", tc.name, got, tc.want)
		}
	}
}
