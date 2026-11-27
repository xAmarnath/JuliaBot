package modules

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"main/internal/gpmc"
)

func TestParseByteRange(t *testing.T) {
	cases := []struct {
		h          string
		start, end int64
		partial    bool
		ok         bool
	}{
		{"", 0, 99, false, true},
		{"bytes=10-19", 10, 19, true, true},
		{"bytes=90-", 90, 99, true, true},
		{"bytes=-10", 90, 99, true, true},
		{"bytes=50-500", 50, 99, true, true},
		{"bytes=100-", 0, 0, false, false},
		{"bytes=20-10", 0, 0, false, false},
		{"bytes=0-1,5-6", 0, 99, false, true},
	}
	for _, c := range cases {
		s, e, p, ok := parseByteRange(c.h, 100)
		if ok != c.ok || (ok && (s != c.start || e != c.end || p != c.partial)) {
			t.Errorf("%q: got %d-%d partial=%v ok=%v", c.h, s, e, p, ok)
		}
	}
}

func TestGPServeRejectsBadKey(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /gp/{key}/{name}", GPServe)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/gp/..%2f..%2fx/a.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d", rec.Code)
	}
}

// TestGPUploadAndServe uploads real files to Google Photos; it only runs with GP_AUTH_DATA set.
func TestGPUploadAndServe(t *testing.T) {
	if os.Getenv("GP_AUTH_DATA") == "" || os.Getenv("GP_LIVE_TEST") == "" {
		t.Skip("set GP_AUTH_DATA and GP_LIVE_TEST=1 to run against Google Photos")
	}
	c, err := gpClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	payload := strings.Repeat("julia-ucl-test-0123456789\n", 4000)
	path := filepath.Join(t.TempDir(), "ucl_test_"+time.Now().Format("150405")+".txt")
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	var events []gpmc.UploadEvent
	key, err := gpUploadFile(ctx, c, path, filepath.Base(path), "text/plain", func(e gpmc.UploadEvent) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uploaded as %s (%d progress events)", key, len(events))
	var sawPut bool
	for _, e := range events {
		if e.Stage == gpmc.StagePut && e.BytesDone > 0 {
			sawPut = true
		}
	}
	if !sawPut {
		t.Fatal("no upload progress events with bytes")
	}
	t.Cleanup(func() { _, _ = c.DeleteByMediaKeys(context.Background(), []string{key}, false) })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /gp/{key}/{name}", GPServe)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	get := func(rangeHdr string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", srv.URL+"/gp/"+key+"/x.txt", nil)
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		var resp *http.Response
		var body []byte
		// A new item can take a few seconds before it is downloadable.
		for i := 0; i < 20; i++ {
			resp, err = http.DefaultClient.Do(req)
			if err == nil && (resp.StatusCode == 200 || resp.StatusCode == 206) {
				body, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
				return resp, body
			}
			if resp != nil {
				resp.Body.Close()
			}
			time.Sleep(3 * time.Second)
		}
		t.Fatalf("never became downloadable (err=%v)", err)
		return nil, nil
	}

	resp, body := get("")
	if string(body) != payload {
		t.Fatalf("full body mismatch: got %d bytes want %d (status %d)", len(body), len(payload), resp.StatusCode)
	}
	resp, body = get("bytes=100-199")
	if resp.StatusCode != 206 || string(body) != payload[100:200] {
		t.Fatalf("range mismatch: status %d, %d bytes", resp.StatusCode, len(body))
	}
	if cr := resp.Header.Get("Content-Range"); cr != "bytes 100-199/"+strconv.Itoa(len(payload)) {
		t.Fatalf("content-range %q", cr)
	}
	_, body = get("bytes=-50")
	if string(body) != payload[len(payload)-50:] {
		t.Fatalf("suffix range mismatch")
	}
}
