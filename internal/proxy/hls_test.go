package proxy

import (
	"net/url"
	"strings"
	"testing"
)

func TestIsPlaylist(t *testing.T) {
	cases := []struct {
		path, ct string
		want     bool
	}{
		{"/hls/master.m3u8", "application/octet-stream", true},
		{"/live/index.M3U8", "", true},
		{"/x", "application/vnd.apple.mpegurl; charset=utf-8", true},
		{"/x", "application/x-mpegURL", true},
		{"/x.m3u8", "text/html", true},
		{"/x.ts", "video/mp2t", false},
		{"/x", "text/html", false},
	}
	for _, c := range cases {
		if got := IsPlaylist(c.path, c.ct); got != c.want {
			t.Fatalf("IsPlaylist(%q,%q)=%v want %v", c.path, c.ct, got, c.want)
		}
	}
}

func TestRewritePlaylist(t *testing.T) {
	doc, err := url.Parse("https://cdn.example.com/hls/vod.m3u8?tok=1")
	if err != nil {
		t.Fatal(err)
	}
	in := strings.Join([]string{
		"#EXTM3U",
		"#EXT-X-VERSION:6",
		`#EXT-X-KEY:METHOD=AES-128,URI="key.bin",IV=0x01`,
		`#EXT-X-MAP:URI="init.mp4"`,
		"#EXT-X-STREAM-INF:BANDWIDTH=800000",
		"720p/index.m3u8",
		`#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="en",URI="https://other.example.com/a.m3u8"`,
		"seg-1.ts",
		"https://cdn2.example.com/seg-2.ts",
		"#EXT-X-ENDLIST",
	}, "\r\n")
	out := string(RewritePlaylist([]byte(in), doc, testWrap))
	for _, want := range []string{
		"#EXTM3U\r\n",
		`URI="P/https://cdn.example.com/hls/key.bin"`,
		`URI="P/https://cdn.example.com/hls/init.mp4"`,
		"P/https://cdn.example.com/hls/720p/index.m3u8\r\n",
		`URI="P/https://other.example.com/a.m3u8"`,
		"P/https://cdn.example.com/hls/seg-1.ts\r\n",
		"P/https://cdn2.example.com/seg-2.ts\r\n",
		"#EXT-X-ENDLIST",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("playlist missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "URI=\"key.bin\"") {
		t.Fatal("relative key URI was not rewritten")
	}
}

func TestRewritePlaylistLeavesUnknownSchemes(t *testing.T) {
	doc, _ := url.Parse("https://cdn.example.com/a.m3u8")
	in := "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"skd://abc\"\nseg.ts\n"
	out := string(RewritePlaylist([]byte(in), doc, testWrap))
	if !strings.Contains(out, "URI=\"skd://abc\"") {
		t.Fatalf("custom scheme must be untouched: %s", out)
	}
	if !strings.Contains(out, "P/https://cdn.example.com/seg.ts") {
		t.Fatalf("segment must be wrapped: %s", out)
	}
}
