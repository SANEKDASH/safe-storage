package client

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"safe-storage/internal/api"
)

const (
	requestTimeout  = 5 * time.Minute
	maxJSONResponse = 8 << 20
	maxErrorBody    = 4096
	maxDownloadSize = 256 << 20
)

// APIError is a non-2xx answer from the server.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server returned %d: %s", e.Status, e.Message)
}

// Client talks to the SFS server and holds the session token after Login.
type Client struct {
	base  string
	http  *http.Client
	token string
}

// NewClient accepts plain HTTP only for loopback hosts or with allowInsecure.
func NewClient(baseURL string, allowInsecure bool, out *Client) error {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(baseURL, "#") {
		return fmt.Errorf("invalid server URL: expected an HTTP or HTTPS URL without credentials, query, or fragment")
	}
	host := u.Hostname()
	if u.Scheme == "http" && !allowInsecure && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("use https for a non-loopback server")
	}
	*out = Client{
		base: strings.TrimRight(u.String(), "/"),
		http: &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	return nil
}

// HasToken reports whether Login succeeded.
func (c *Client) HasToken() bool {
	return c.token != ""
}

// send returns an open response for 2xx statuses. The caller closes the body.
func (c *Client) send(method, path, contentType string, body io.Reader, resp **http.Response) error {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	r, err := c.http.Do(req)
	if err != nil {
		return err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		defer r.Body.Close()
		message, _ := io.ReadAll(io.LimitReader(r.Body, maxErrorBody))
		return &APIError{Status: r.StatusCode, Message: strings.TrimSpace(string(message))}
	}
	*resp = r
	return nil
}

func (c *Client) doJSON(method, path string, body, out any) error {
	var reader io.Reader
	var contentType string
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
		contentType = "application/json"
	}
	var resp *http.Response
	if err := c.send(method, path, contentType, reader, &resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxJSONResponse)
	if out == nil {
		_, _ = io.Copy(io.Discard, limited)
		return nil
	}
	return json.NewDecoder(limited).Decode(out)
}

func (c *Client) Register(req *api.RegisterRequest) error {
	return c.doJSON(http.MethodPost, "/register", req, nil)
}

// Salt fetches the Argon2id salt for login.
func (c *Client) Salt(login string, out *[]byte) error {
	var response api.SaltResponse
	if err := c.doJSON(http.MethodGet, "/salt?login="+url.QueryEscape(login), nil, &response); err != nil {
		return err
	}
	*out = response.Salt
	return nil
}

// Login exchanges login and Auth_Key for a session token and keeps it in the client.
func (c *Client) Login(login string, authKey []byte) error {
	var response api.LoginResponse
	if err := c.doJSON(http.MethodPost, "/login", api.LoginRequest{Login: login, AuthKey: authKey}, &response); err != nil {
		return err
	}
	if response.Token == "" {
		return fmt.Errorf("login response contained an empty token")
	}
	c.token = response.Token
	return nil
}

// UserKey fetches the active public key bundle. Use VerifyPeerKey before trusting it.
func (c *Client) UserKey(login string, out *api.KeyInfo) error {
	return c.doJSON(http.MethodGet, "/users/"+url.PathEscape(login)+"/keys", nil, out)
}

// KeyByID fetches a public key bundle. Use VerifyPeerKey before trusting it.
func (c *Client) KeyByID(keyID [16]byte, out *api.KeyInfo) error {
	return c.doJSON(http.MethodGet, "/keys/"+hex.EncodeToString(keyID[:]), nil, out)
}

func (c *Client) CRL(out *[][]byte) error {
	var response api.CRLResponse
	if err := c.doJSON(http.MethodGet, "/crl", nil, &response); err != nil {
		return err
	}
	*out = response.RevokedKeyIDs
	return nil
}

func (c *Client) Rotate(req *api.RotateRequest) error {
	return c.doJSON(http.MethodPost, "/keys/rotate", req, nil)
}

func (c *Client) Revoke(keyID [16]byte) error {
	return c.doJSON(http.MethodPost, "/keys/revoke", api.RevokeRequest{KeyID: keyID[:]}, nil)
}

// Upload sends a raw SFS container and writes the new file id to out.
func (c *Client) Upload(container []byte, out *int64) error {
	var resp *http.Response
	if err := c.send(http.MethodPost, "/files", "application/octet-stream", bytes.NewReader(container), &resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	var response api.UploadResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponse)).Decode(&response); err != nil {
		return err
	}
	*out = response.FileID
	return nil
}

func (c *Client) Grant(fileID int64, grants []api.Grant) error {
	return c.doJSON(http.MethodPost, "/files/"+strconv.FormatInt(fileID, 10)+"/access", api.GrantRequest{Grants: grants}, nil)
}

func (c *Client) ListFiles(out *[]api.FileInfo) error {
	var response api.FileListResponse
	if err := c.doJSON(http.MethodGet, "/files", nil, &response); err != nil {
		return err
	}
	*out = response.Files
	return nil
}

// MyAccess lists the caller's envelopes with optional file and key filters.
func (c *Client) MyAccess(fileID int64, keyID *[16]byte, out *[]api.AccessItem) error {
	query := url.Values{}
	if fileID > 0 {
		query.Set("file_id", strconv.FormatInt(fileID, 10))
	}
	if keyID != nil {
		query.Set("key_id", hex.EncodeToString(keyID[:]))
	}
	path := "/access"
	if len(query) != 0 {
		path += "?" + query.Encode()
	}
	var response api.AccessResponse
	if err := c.doJSON(http.MethodGet, path, nil, &response); err != nil {
		return err
	}
	*out = response.Items
	return nil
}

// Download streams at most maxDownloadSize bytes into dst and rejects a longer answer.
func (c *Client) Download(fileID int64, dst io.Writer) error {
	var resp *http.Response
	if err := c.send(http.MethodGet, "/files/"+strconv.FormatInt(fileID, 10), "", nil, &resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxDownloadSize))
	if err != nil || n < maxDownloadSize {
		return err
	}
	var extra [1]byte
	if _, err := io.ReadFull(resp.Body, extra[:]); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("download exceeds %d bytes", maxDownloadSize)
	}
	return nil
}
