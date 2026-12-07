// Rust TLS Gateway - Go 标准库零依赖调用示例
// 运行：go run clients/go_client.go custom_chrome_pq_macos
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type FetchRequest struct {
	Method                string      `json:"method"`
	URL                   string      `json:"url"`
	Profile               string      `json:"profile"`
	SessionID             string      `json:"session_id,omitempty"`
	Proxy                 *string     `json:"proxy,omitempty"`
	Headers               [][2]string `json:"headers,omitempty"`
	ReplaceDefaultHeaders bool        `json:"replace_default_headers,omitempty"`
	BodyText              *string     `json:"body_text,omitempty"`
	BodyB64               *string     `json:"body_b64,omitempty"`
	TimeoutMS             uint64      `json:"timeout_ms,omitempty"`
	FollowRedirects       bool        `json:"follow_redirects,omitempty"`
	ForceHTTP1            bool        `json:"force_http1,omitempty"`
}

type FetchResponse struct {
	Status      uint16      `json:"status"`
	HTTPVersion string      `json:"http_version"`
	FinalURL    string      `json:"final_url"`
	Headers     [][2]string `json:"headers"`
	BodyLen     int         `json:"body_len"`
	BodyB64     string      `json:"body_b64"`
	ElapsedMS   uint64      `json:"elapsed_ms"`
	Profile     string      `json:"profile"`
	SessionID   string      `json:"session_id"`
}

type GatewayClient struct {
	BaseURL string
	HTTP    *http.Client
}

func NewGatewayClient(baseURL string) *GatewayClient {
	return &GatewayClient{
		BaseURL: baseURL,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 128,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

func (g *GatewayClient) Fetch(req FetchRequest) (*FetchResponse, []byte, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	resp, err := g.HTTP.Post(g.BaseURL+"/v1/fetch", "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("gateway status %d: %s", resp.StatusCode, string(data))
	}
	var out FetchResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, nil, err
	}
	body, err := base64.StdEncoding.DecodeString(out.BodyB64)
	if err != nil {
		return nil, nil, err
	}
	return &out, body, nil
}

func main() {
	profile := "custom_chrome_pq_macos"
	if len(os.Args) > 1 {
		profile = os.Args[1]
	}
	baseURL := os.Getenv("TLS_GW_URL")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:18080"
	}

	gw := NewGatewayClient(baseURL)
	out, body, err := gw.Fetch(FetchRequest{
		Method:    "GET",
		URL:       "https://tls.peet.ws/api/all",
		Profile:   profile,
		TimeoutMS: 15000,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch failed: %v\n", err)
		os.Exit(1)
	}

	var peet struct {
		TLS struct {
			JA4     string `json:"ja4"`
			JA3Hash string `json:"ja3_hash"`
		} `json:"tls"`
		HTTP2 struct {
			Akamai string `json:"akamai_fingerprint"`
		} `json:"http2"`
	}
	_ = json.Unmarshal(body, &peet)

	summary := map[string]any{
		"client":       "go",
		"status":       out.Status,
		"http_version": out.HTTPVersion,
		"ja4":          peet.TLS.JA4,
		"ja3_hash":     peet.TLS.JA3Hash,
		"akamai_h2":    peet.HTTP2.Akamai,
	}
	enc, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(enc))
}
