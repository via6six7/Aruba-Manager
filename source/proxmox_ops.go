package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// pveOperator is the minimal set of Proxmox operations needed by the
// installer. Both a short-lived administrator ticket and a restricted API
// token can implement it. The guided v0.1.4.14-alpha.1 workflow uses the in-memory
// administrator ticket directly so it does not need to create cluster-wide
// roles, ACL entries, or token objects.
type pveOperator interface {
	get(context.Context, string, any) error
	post(context.Context, string, url.Values, any) error
	put(context.Context, string, url.Values, any) error
	delete(context.Context, string, url.Values, any) error
	uploadFile(context.Context, string, string, string, string, func(int64, int64)) (string, error)
	waitTask(context.Context, string, string, func(string)) error
}

func newProxmoxFormRequest(ctx context.Context, method, endpoint string, values url.Values) (*http.Request, error) {
	// Proxmox rejects request bodies on DELETE with HTTP 501 "Unexpected content
	// for method DELETE". DELETE parameters belong in the URL query string.
	// POST and PUT continue to use application/x-www-form-urlencoded bodies.
	var body io.Reader
	if method == http.MethodDelete {
		if len(values) > 0 {
			u, err := url.Parse(endpoint)
			if err != nil {
				return nil, err
			}
			query := u.Query()
			for key, items := range values {
				for _, item := range items {
					query.Add(key, item)
				}
			}
			u.RawQuery = query.Encode()
			endpoint = u.String()
		}
		values = nil
	} else if values != nil {
		body = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	if values != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return req, nil
}

func (c *proxmoxClient) requestForm(ctx context.Context, method, path string, values url.Values, out interface{}) error {
	req, err := newProxmoxFormRequest(ctx, method, c.base+"/"+strings.TrimLeft(path, "/"), values)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.tokenID+"="+c.tokenSecret)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("Proxmox API request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 1200 {
			msg = msg[:1200]
		}
		return fmt.Errorf("Proxmox API returned HTTP %d: %s", resp.StatusCode, msg)
	}
	if out == nil {
		return nil
	}
	var env pveEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("invalid Proxmox API response: %w", err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("invalid Proxmox API data: %w", err)
	}
	return nil
}

func (c *proxmoxClient) post(ctx context.Context, path string, values url.Values, out interface{}) error {
	return c.requestForm(ctx, http.MethodPost, path, values, out)
}
func (c *proxmoxClient) put(ctx context.Context, path string, values url.Values, out interface{}) error {
	return c.requestForm(ctx, http.MethodPut, path, values, out)
}
func (c *proxmoxClient) delete(ctx context.Context, path string, values url.Values, out interface{}) error {
	return c.requestForm(ctx, http.MethodDelete, path, values, out)
}

func waitTaskGeneric(ctx context.Context, node, upid string, notify func(string), get func(context.Context, string, any) error) error {
	if strings.TrimSpace(upid) == "" {
		return nil
	}
	escaped := url.PathEscape(upid)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		var status struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
			Type       string `json:"type"`
		}
		if err := get(ctx, "nodes/"+url.PathEscape(node)+"/tasks/"+escaped+"/status", &status); err != nil {
			return err
		}
		if status.Status == "stopped" {
			if status.ExitStatus == "OK" {
				return nil
			}
			var logLines []struct {
				N int    `json:"n"`
				T string `json:"t"`
			}
			_ = get(ctx, "nodes/"+url.PathEscape(node)+"/tasks/"+escaped+"/log?limit=50", &logLines)
			var tail []string
			for _, line := range logLines {
				if strings.TrimSpace(line.T) != "" {
					tail = append(tail, line.T)
				}
			}
			return fmt.Errorf("Proxmox task failed (%s): %s", status.ExitStatus, strings.Join(tail, " | "))
		}
		if notify != nil {
			notify("Proxmox task is running")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *proxmoxClient) waitTask(ctx context.Context, node, upid string, notify func(string)) error {
	return waitTaskGeneric(ctx, node, upid, notify, c.get)
}

func (c *ticketClient) waitTask(ctx context.Context, node, upid string, notify func(string)) error {
	return waitTaskGeneric(ctx, node, upid, notify, c.get)
}

type uploadProgressReader struct {
	r        io.Reader
	sent     int64
	total    int64
	progress func(sent, total int64)
}

func (r *uploadProgressReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.sent += int64(n)
		if r.progress != nil {
			r.progress(r.sent, r.total)
		}
	}
	return n, err
}

func multipartUploadBody(content, filePath string, progress func(sent, total int64)) (io.ReadCloser, string, int64, error) {
	st, err := os.Stat(filePath)
	if err != nil {
		return nil, "", 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, "", 0, fmt.Errorf("upload source is not a regular file: %s", filePath)
	}

	// Proxmox's upload endpoint does not accept HTTP/1.1 chunked request
	// bodies. Build only the small multipart framing in memory, stream the
	// file itself from disk, and publish the exact Content-Length.
	var framing bytes.Buffer
	mw := multipart.NewWriter(&framing)
	if err := mw.WriteField("content", content); err != nil {
		return nil, "", 0, err
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="filename"; filename="%s"`, strings.ReplaceAll(filepath.Base(filePath), `"`, "")))
	h.Set("Content-Type", "application/octet-stream")
	if _, err := mw.CreatePart(h); err != nil {
		return nil, "", 0, err
	}
	preambleLen := framing.Len()
	preamble := append([]byte(nil), framing.Bytes()...)
	if err := mw.Close(); err != nil {
		return nil, "", 0, err
	}
	epilogue := append([]byte(nil), framing.Bytes()[preambleLen:]...)

	f, err := os.Open(filePath)
	if err != nil {
		return nil, "", 0, err
	}
	fileReader := &uploadProgressReader{r: f, total: st.Size(), progress: progress}
	body := io.MultiReader(bytes.NewReader(preamble), fileReader, bytes.NewReader(epilogue))
	length := int64(len(preamble)) + st.Size() + int64(len(epilogue))
	return struct {
		io.Reader
		io.Closer
	}{Reader: body, Closer: f}, mw.FormDataContentType(), length, nil
}

func uploadFileGeneric(
	ctx context.Context,
	httpClient *http.Client,
	base, node, storage, content, filePath string,
	progress func(sent, total int64),
	applyAuth func(*http.Request),
) (string, error) {
	switch content {
	case "iso", "vztmpl", "import":
	default:
		return "", fmt.Errorf("unsupported Proxmox upload content type %q; upload API accepts iso, vztmpl, or import", content)
	}
	body, contentType, contentLength, err := multipartUploadBody(content, filePath, progress)
	if err != nil {
		return "", err
	}
	defer body.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(storage)+"/upload", body)
	if err != nil {
		return "", err
	}
	req.ContentLength = contentLength
	req.TransferEncoding = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", contentType)
	applyAuth(req)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upload to Proxmox failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 1200 {
			msg = msg[:1200]
		}
		return "", fmt.Errorf("Proxmox upload returned HTTP %d: %s", resp.StatusCode, msg)
	}
	var env pveEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", err
	}
	var upid string
	if err := json.Unmarshal(env.Data, &upid); err != nil {
		return "", fmt.Errorf("unexpected upload response: %w", err)
	}
	return upid, nil
}

func (c *proxmoxClient) uploadFile(ctx context.Context, node, storage, content, filePath string, progress func(sent, total int64)) (string, error) {
	return uploadFileGeneric(ctx, c.client, c.base, node, storage, content, filePath, progress, func(req *http.Request) {
		req.Header.Set("Authorization", "PVEAPIToken="+c.tokenID+"="+c.tokenSecret)
	})
}

func (c *ticketClient) uploadFile(ctx context.Context, node, storage, content, filePath string, progress func(sent, total int64)) (string, error) {
	return uploadFileGeneric(ctx, c.client, c.base, node, storage, content, filePath, progress, func(req *http.Request) {
		req.Header.Set("Cookie", "PVEAuthCookie="+c.ticket)
		req.Header.Set("CSRFPreventionToken", c.csrf)
	})
}

func safeWriteTemp(dir, name string, data []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func form(values map[string]string) url.Values {
	out := url.Values{}
	for key, value := range values {
		if value != "" {
			out.Set(key, value)
		}
	}
	return out
}

func parseUPID(data json.RawMessage) string {
	var value string
	_ = json.Unmarshal(data, &value)
	return value
}

func encodeJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return bytes.TrimSpace(b)
}
