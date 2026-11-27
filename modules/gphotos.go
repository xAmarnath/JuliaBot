package modules

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	tg "github.com/xAmarnath/gogram/telegram"

	"main/internal/disguise"
	"main/internal/gpmc"
)

var (
	gpOnce   sync.Once
	gpShared *gpmc.Client
	gpErr    error
)

// gpClient builds the Google Photos client from GP_AUTH_DATA on first use.
func gpClient() (*gpmc.Client, error) {
	gpOnce.Do(func() {
		auth := os.Getenv("GP_AUTH_DATA")
		if auth == "" {
			gpErr = errors.New("GP_AUTH_DATA is not set")
			return
		}
		var opts []gpmc.Option
		if p := os.Getenv("GP_PROXY"); p != "" {
			opts = append(opts, gpmc.WithProxy(p))
		}
		gpShared, gpErr = gpmc.New(auth, opts...)
	})
	return gpShared, gpErr
}

// gpPublicBase is where /gp links are reachable: GP_PUBLIC_URL, else the Heroku app URL.
func gpPublicBase() string {
	if u := strings.TrimRight(os.Getenv("GP_PUBLIC_URL"), "/"); u != "" {
		return u
	}
	if app := os.Getenv("HEROKU_APP_NAME"); app != "" {
		return "https://" + app + ".herokuapp.com"
	}
	return ""
}

// gpUploadFile uploads a local file and returns its media key. Anything that is not a photo or
// video is wrapped in a small MP4 so Google Photos accepts it; GPServe unwraps it again.
func gpUploadFile(ctx context.Context, c *gpmc.Client, path, name string, mime string, progress func(gpmc.UploadEvent)) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := st.Size()
	head := make([]byte, 512)
	n, _ := f.ReadAt(head, 0)
	head = head[:n]

	commit, uploadSize := name, size
	open := func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(f, 0, size)), nil }
	if size == 0 || disguise.ShouldWrap(mime, name, head) {
		commit = name + ".mp4"
		// The random tail makes each upload unique: identical content would otherwise resolve to
		// an earlier item that may since have been deleted.
		tail := make([]byte, 16)
		_, _ = rand.Read(tail)
		_, uploadSize = disguise.WrapTail(name, nil, size, tail)
		open = func() (io.ReadCloser, error) {
			r, _ := disguise.WrapTail(name, io.NewSectionReader(f, 0, size), size, tail)
			return io.NopCloser(r), nil
		}
	}
	res, err := c.UploadStreamProgress(ctx, commit, uploadSize, time.Now(), open, gpmc.UploadOpts{Force: true, OverrideName: commit}, progress)
	if err != nil {
		return "", err
	}
	if res.MediaKey == "" {
		return "", gpmc.ErrUploadRejected
	}
	return res.MediaKey, nil
}

// UclHandle uploads the replied-to Telegram file to Google Photos and replies with links.
func UclHandle(m *tg.NewMessage) error {
	c, err := gpClient()
	if err != nil {
		_, err = m.Reply("Google Photos is not configured: " + html.EscapeString(err.Error()))
		return err
	}
	r, name, err := ResolveDownloadSource(m)
	if err != nil {
		_, err = m.Reply(html.EscapeString(err.Error()))
		return err
	}
	if r == nil || r.File == nil {
		_, err = m.Reply("Reply to a file, or pass a t.me message link.")
		return err
	}
	if name == "" {
		name = r.File.Name
	}
	name = filepath.Base(name)
	if name == "." || name == string(filepath.Separator) || name == "" {
		_, err = m.Reply("Invalid filename.")
		return err
	}
	dir := filepath.Join("downloads", "ucl")
	if err = os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, "job-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, name)

	view, err := newTransferProgress(m, "Downloading", name, r.File.Size, time.Second)
	if err != nil {
		return err
	}
	ctx, done := TrackUserFileTransfer(view.status, m.SenderID())
	defer done()
	start := time.Now()
	opt := &tg.DownloadOptions{Ctx: ctx, FileName: path, ProgressManager: view.Progress(ctx, 0, 1, 1, TransferMediaDC(r.Media()))}
	if _, err = TransferDownload(r, opt); err != nil {
		phase, detail := "Failed", err.Error()
		message := "Download failed: " + html.EscapeString(err.Error())
		if errors.Is(err, context.Canceled) {
			phase, detail, message = "Cancelled", "Partial download removed.", "Download cancelled."
		}
		return view.Finish(phase, detail, message)
	}

	_ = view.BeginPhase(ctx, "Hashing", r.File.Size)
	progress := newGPProgress(ctx, view, name)
	mime := ""
	if d := r.Document(); d != nil {
		mime = d.MimeType
	} else if r.Photo() != nil {
		mime = "image/jpeg"
	}
	key, err := gpUploadFile(ctx, c, path, name, mime, progress.Report)
	if err != nil {
		phase, detail := "Failed", err.Error()
		message := "Upload to Google Photos failed: " + html.EscapeString(err.Error())
		if errors.Is(err, context.Canceled) {
			phase, detail, message = "Cancelled", "Nothing was kept.", "Upload cancelled."
		}
		return view.Finish(phase, detail, message)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Uploaded %s (%s) in <code>%s</code>\n", transferCaption(name), HumanBytes(uint64(max(0, r.File.Size))), time.Since(start).Round(time.Second))
	if base := gpPublicBase(); base != "" {
		fmt.Fprintf(&b, "\n<b>Stream / download link</b> (does not expire):\n%s", gpLink(base, key, name))
	}
	if direct, _, derr := c.GetDownloadURL(ctx, key); derr == nil && direct != "" {
		fmt.Fprintf(&b, "\n\n<b>Direct Google link</b> (expires after a few hours):\n%s", html.EscapeString(direct))
	}
	return view.Finish("Completed", "Uploaded to Google Photos", b.String())
}

// gpProgress turns Google Photos upload events into the same speed / ETA / percent display that
// /ul shows, either through the widget or, when widgets are unavailable, as an edited message.
type gpProgress struct {
	ctx        context.Context
	view       *transferProgressView
	name       string
	generation uint64
	started    time.Time
	lastAt     time.Time
	lastBytes  int64
	speed      float64
	nextText   time.Time
}

func newGPProgress(ctx context.Context, view *transferProgressView, name string) *gpProgress {
	view.mu.Lock()
	gen := view.generation
	view.mu.Unlock()
	now := time.Now()
	return &gpProgress{ctx: ctx, view: view, name: name, generation: gen, started: now, lastAt: now}
}

func (p *gpProgress) Report(ev gpmc.UploadEvent) {
	if p.ctx.Err() != nil {
		return
	}
	if ev.Stage != gpmc.StagePut && ev.Stage != gpmc.StageCommit {
		if ev.Stage == gpmc.StageGetToken {
			p.started, p.lastAt, p.lastBytes = time.Now(), time.Now(), 0
			_ = p.view.BeginPhase(p.ctx, "Uploading", ev.BytesTotal)
			p.view.mu.Lock()
			p.generation = p.view.generation
			p.view.mu.Unlock()
		}
		return
	}
	now := time.Now()
	if dt := now.Sub(p.lastAt).Seconds(); dt >= 0.5 {
		inst := float64(ev.BytesDone-p.lastBytes) / dt
		if p.speed == 0 {
			p.speed = inst
		} else {
			p.speed = 0.6*p.speed + 0.4*inst
		}
		p.lastAt, p.lastBytes = now, ev.BytesDone
	}
	elapsed := now.Sub(p.started).Seconds()
	info := &tg.ProgressInfo{Phase: "uploading", FileName: p.name, TotalSize: ev.BytesTotal, Current: ev.BytesDone,
		CurrentSpeed: p.speed, Elapsed: elapsed}
	if elapsed > 0 {
		info.AverageSpeed = float64(ev.BytesDone) / elapsed
	}
	if ev.BytesTotal > 0 {
		info.Percentage = float64(ev.BytesDone) / float64(ev.BytesTotal) * 100
	}
	if p.speed > 0 && ev.BytesTotal > ev.BytesDone {
		info.ETA = float64(ev.BytesTotal-ev.BytesDone) / p.speed
	}
	if ev.Stage == gpmc.StageCommit {
		info.Phase = "finalizing"
	}
	if p.view.widget {
		p.view.updateProgress(p.ctx, info, 0, 1, 1, "Google Photos", p.generation)
		return
	}
	if now.Before(p.nextText) && ev.Stage != gpmc.StageCommit {
		return
	}
	p.nextText = now.Add(5 * time.Second)
	text := fmt.Sprintf("Uploading %s to Google Photos\n%.0f%% - %s / %s\nSpeed: %s - ETA: %s", transferCaption(p.name), info.Percentage,
		HumanBytes(uint64(max(0, ev.BytesDone))), HumanBytes(uint64(max(0, ev.BytesTotal))), info.SpeedString(), info.ETAString())
	_, _ = p.view.status.Edit(text, &tg.SendOptions{ParseMode: tg.HTML, ReplyMarkup: transferCancelKeyboard(p.view.status.ID)})
}

func gpLink(base, key, name string) string {
	return html.EscapeString(base + "/gp/" + key + "/" + url.PathEscape(name))
}

// ---- stable link endpoint ----

type gpMeta struct {
	disguised bool
	offset    int64
	size      int64
	name      string
}

type gpURL struct {
	url string
	exp time.Time
}

var (
	gpKeyRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	gpMetaCache sync.Map // media key -> gpMeta
	gpURLCache  sync.Map // media key -> gpURL
)

const gpURLTTL = 20 * time.Minute

func gpDirectURL(ctx context.Context, c *gpmc.Client, key string, fresh bool) (string, error) {
	if !fresh {
		if v, ok := gpURLCache.Load(key); ok && time.Now().Before(v.(gpURL).exp) {
			return v.(gpURL).url, nil
		}
	}
	u, _, err := c.GetDownloadURL(ctx, key)
	if err != nil {
		return "", err
	}
	if u == "" {
		return "", errors.New("empty download url")
	}
	gpURLCache.Store(key, gpURL{u, time.Now().Add(gpURLTTL)})
	return u, nil
}

// gpProbe reads the start of the object to see whether it is one of our wrapped uploads.
func gpProbe(ctx context.Context, c *gpmc.Client, dl string) (gpMeta, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dl, nil)
	if err != nil {
		return gpMeta{}, err
	}
	req.Header.Set("Range", "bytes=0-65535")
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		return gpMeta{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return gpMeta{}, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	ver, hdr, off, err := disguise.PeekMeta(head)
	if errors.Is(err, disguise.ErrNotDisguised) {
		return gpMeta{}, nil
	}
	if err != nil || ver != 1 {
		return gpMeta{}, errors.New("unsupported wrapped file")
	}
	return gpMeta{disguised: true, offset: int64(off), size: hdr.PayloadSize, name: hdr.Filename}, nil
}

// parseByteRange handles a single "bytes=a-b", "a-" or "-n" range against a payload of size.
func parseByteRange(h string, size int64) (start, end int64, partial, ok bool) {
	if h == "" {
		return 0, size - 1, false, true
	}
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, size - 1, false, true
	}
	a, b, _ := strings.Cut(spec, "-")
	switch {
	case a == "" && b != "":
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false, false
		}
		return max(0, size-n), size - 1, true, true
	case a != "":
		s, err := strconv.ParseInt(a, 10, 64)
		if err != nil || s < 0 || s >= size {
			return 0, 0, false, false
		}
		e := size - 1
		if b != "" {
			v, err := strconv.ParseInt(b, 10, 64)
			if err != nil || v < s {
				return 0, 0, false, false
			}
			e = min(v, size-1)
		}
		return s, e, true, true
	}
	return 0, size - 1, false, true
}

// GPServe serves /gp/{key}/{name}. Plain photos and videos redirect to a fresh Google URL;
// wrapped files are streamed through the bot with the wrapper stripped and Range supported.
func GPServe(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !gpKeyRe.MatchString(key) {
		http.NotFound(w, r)
		return
	}
	c, err := gpClient()
	if err != nil {
		http.Error(w, "not configured", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	dl, err := gpDirectURL(ctx, c, key, false)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var meta gpMeta
	if v, ok := gpMetaCache.Load(key); ok {
		meta = v.(gpMeta)
	} else {
		if meta, err = gpProbe(ctx, c, dl); err != nil {
			http.Error(w, "upstream error", http.StatusBadGateway)
			return
		}
		gpMetaCache.Store(key, meta)
	}
	if !meta.disguised {
		http.Redirect(w, r, dl, http.StatusFound)
		return
	}

	start, end, partial, ok := parseByteRange(r.Header.Get("Range"), meta.size)
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", meta.size))
		http.Error(w, "bad range", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	mime := disguise.MIMEForFilename(meta.name)
	if mime == "" {
		mime = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Type", mime)
	h.Set("Accept-Ranges", "bytes")
	h.Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	h.Set("Content-Disposition", "inline; filename*=UTF-8''"+url.PathEscape(meta.name))
	status := http.StatusOK
	if partial {
		status = http.StatusPartialContent
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, meta.size))
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}

	resp, err := gpFetchRange(ctx, c, key, dl, meta.offset+start, meta.offset+end)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		// The video host ignores Range and streams from byte 0, so skip to the wanted offset.
		if _, err := io.CopyN(io.Discard, resp.Body, meta.offset+start); err != nil {
			http.Error(w, "upstream error", http.StatusBadGateway)
			return
		}
	}
	w.WriteHeader(status)
	_, _ = io.CopyN(w, resp.Body, end-start+1)
}

func gpFetchRange(ctx context.Context, c *gpmc.Client, key, dl string, from, to int64) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, dl, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, to))
		resp, err := c.HTTPClient().Do(req)
		if err != nil {
			return nil, err
		}
		if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusGone) && attempt == 0 {
			resp.Body.Close()
			if dl, err = gpDirectURL(ctx, c, key, true); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			resp.Body.Close()
			return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
		}
		return resp, nil
	}
}

func init() {
	QueueHandlerRegistration(registerCloudHandlers)

	Mods.AddModule("Cloud", `<b>Here are the commands available in Cloud module:</b>

<code>/ucl</code> - Reply to a file (or pass a t.me link) to upload it to Google Photos and get a stream/download link`)
}

func registerCloudHandlers() {
	OnCommand(Client, "cmd:ucl", UclHandle, tg.CustomFilter(FilterTransferUser))
}
