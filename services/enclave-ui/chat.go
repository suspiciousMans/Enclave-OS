package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// chat forwards one conversation to the box's gateway and streams the answer
// back to the browser.
//
// The console does not decide anything here: it sends the agent name and the
// data class the operator picked, and the gateway's manifests decide what
// actually happens. The response headers it passes through
// (X-Enclave-Backend, X-Enclave-Rerouted) are the gateway's own verdict, which
// is why the UI can show "kept on this machine" truthfully instead of
// guessing.
func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent     string            `json:"agent"`
		DataClass string            `json:"data_class"`
		Model     string            `json:"model"`
		Messages  []json.RawMessage `json:"messages"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	if req.Agent == "" {
		req.Agent = "enclave-harness"
	}
	if req.Model == "" {
		req.Model = "local/default"
	}
	body, _ := json.Marshal(map[string]any{
		"model":    req.Model,
		"messages": req.Messages,
		"stream":   true,
	})
	up, err := http.NewRequestWithContext(r.Context(), "POST", strings.TrimSuffix(s.cfg.Gateway, "/")+"/v1/chat/completions", strings.NewReader(string(body)))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("X-Enclave-Agent", req.Agent)
	if req.DataClass != "" {
		up.Header.Set("X-Enclave-Data-Class", req.DataClass)
	}
	resp, err := s.http.Do(up)
	if err != nil {
		fail(w, http.StatusBadGateway, "the gateway is not answering: "+err.Error())
		return
	}
	defer resp.Body.Close()

	// The routing verdict is known before the first token: hand it to the page.
	w.Header().Set("X-Enclave-Backend", resp.Header.Get("X-Enclave-Backend"))
	if resp.Header.Get("X-Enclave-Rerouted") != "" {
		w.Header().Set("X-Enclave-Rerouted", "true")
	}
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 8<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if err != io.EOF {
				// The stream is already open; the client sees a short answer
				// rather than a 500 it can't do anything with.
				time.Sleep(10 * time.Millisecond)
			}
			return
		}
	}
}
