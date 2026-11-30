package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"testing"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

func containerForTest(t *testing.T, kekID [16]byte, bodySize int, out *[]byte) {
	t.Helper()
	head := crypto.FileHeader{Version: crypto.FileHeaderProtoVersion, KEKKeyID: kekID}
	copy(head.Magic[:], crypto.FileHeaderMagicBytes)
	if _, err := rand.Read(head.FileNonce[:]); err != nil {
		t.Fatal(err)
	}
	var serialized [crypto.FileHeaderSize]byte
	crypto.SerializeFileHeader(&head, &serialized)

	data := make([]byte, len(serialized)+bodySize)
	copy(data, serialized[:])
	if _, err := rand.Read(data[len(serialized):]); err != nil {
		t.Fatal(err)
	}
	*out = data
}

func rawRequest(s *Server, method string, path string, token string, body []byte, rec *httptest.ResponseRecorder) {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	mux := http.NewServeMux()
	s.Routes(mux)
	mux.ServeHTTP(rec, req)
}

func uploadForTest(t *testing.T, s *Server, u *testUser, container []byte, out *int64) {
	t.Helper()
	rec := httptest.NewRecorder()
	rawRequest(s, http.MethodPost, "/files", u.Token, container, rec)
	expectFileStatus(t, rec, http.StatusCreated)
	var response api.UploadResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	*out = response.FileID
}

func filePath(fileID int64) string {
	return "/files/" + strconv.FormatInt(fileID, 10)
}

func testGrant(sender, recipient *testUser) api.Grant {
	return api.Grant{
		RecipientKeyID: bytes.Clone(recipient.Bundle.KeyID[:]),
		SenderKeyID:    bytes.Clone(sender.Bundle.KeyID[:]),
		EphemeralPub:   bytes.Repeat([]byte{1}, 32),
		WrapNonce:      bytes.Repeat([]byte{2}, 12),
		CipherDEK:      bytes.Repeat([]byte{3}, 48),
		Signature:      bytes.Repeat([]byte{4}, 64),
	}
}

func grantForTest(t *testing.T, s *Server, sender *testUser, recipient *testUser, fileID int64, rec *httptest.ResponseRecorder) {
	t.Helper()
	doRequest(s, http.MethodPost, filePath(fileID)+"/access", sender.Token,
		api.GrantRequest{Grants: []api.Grant{testGrant(sender, recipient)}}, rec)
}

func expectFileStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body.String())
	}
}

func newFileServerForTest(t *testing.T, s *Server) {
	t.Helper()
	newServerForTest(t, s)
	s.DataDir = t.TempDir()
}

func assertNoFiles(t *testing.T, s *Server) {
	t.Helper()
	entries, err := os.ReadDir(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("found %d blobs after rejected upload", len(entries))
	}
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM files").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("found %d database files after rejected upload", count)
	}
}

func assertNoAccess(t *testing.T, s *Server, user *testUser, fileID int64) {
	t.Helper()
	var count int
	if err := s.DB.QueryRow(`
		SELECT count(*) FROM file_access a JOIN users u ON a.user_id = u.id
		WHERE a.file_id = ? AND u.login = ?
	`, fileID, user.Login).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("found %d access rows for %q", count, user.Login)
	}
}

func uploadAndGrantOwner(t *testing.T, s *Server, owner *testUser, container []byte) int64 {
	t.Helper()
	var fileID int64
	uploadForTest(t, s, owner, container, &fileID)
	rec := httptest.NewRecorder()
	grantForTest(t, s, owner, owner, fileID, rec)
	expectFileStatus(t, rec, http.StatusCreated)
	return fileID
}

func assertDownload(t *testing.T, s *Server, user *testUser, fileID int64, want []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	rawRequest(s, http.MethodGet, filePath(fileID), user.Token, nil, rec)
	expectFileStatus(t, rec, http.StatusOK)
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatal("downloaded bytes differ from upload")
	}
}

func TestUploadAndDownload(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 4096, &container)
	fileID := uploadAndGrantOwner(t, &s, &alice, container)
	assertDownload(t, &s, &alice, fileID, container)
}

func TestUploadRequiresAuth(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	rec := httptest.NewRecorder()
	rawRequest(&s, http.MethodPost, "/files", "", nil, rec)
	expectFileStatus(t, rec, http.StatusUnauthorized)
	assertNoFiles(t, &s)
}

func TestUploadBadContainer(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	badMagic, badVersion := bytes.Clone(container), bytes.Clone(container)
	badMagic[0] ^= 1
	badVersion[4] ^= 1

	tests := []struct {
		name string
		body []byte
	}{
		{"wrong magic", badMagic},
		{"wrong version", badVersion},
		{"short body", container[:minContainerSize-1]},
		{"empty body", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rawRequest(&s, http.MethodPost, "/files", alice.Token, tt.body, rec)
			expectFileStatus(t, rec, http.StatusBadRequest)
			assertNoFiles(t, &s)
		})
	}
}

func TestUploadForeignKEK(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)

	var container []byte
	containerForTest(t, bob.Bundle.KeyID, 32, &container)
	rec := httptest.NewRecorder()
	rawRequest(&s, http.MethodPost, "/files", alice.Token, container, rec)
	expectFileStatus(t, rec, http.StatusBadRequest)
	assertNoFiles(t, &s)
}

func TestUploadInactiveKEK(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)
	if _, err := s.DB.Exec("UPDATE user_keys SET status = 'DEPRECATED' WHERE key_id = ?", alice.Bundle.KeyID[:]); err != nil {
		t.Fatal(err)
	}

	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	rec := httptest.NewRecorder()
	rawRequest(&s, http.MethodPost, "/files", alice.Token, container, rec)
	expectFileStatus(t, rec, http.StatusBadRequest)
	assertNoFiles(t, &s)
}

func TestUploadTooLarge(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	s.MaxUploadBytes = 1024
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 1024, &container)
	rec := httptest.NewRecorder()
	rawRequest(&s, http.MethodPost, "/files", alice.Token, container, rec)
	expectFileStatus(t, rec, http.StatusRequestEntityTooLarge)
	assertNoFiles(t, &s)
}

func TestDownloadIDOR(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	fileID := uploadAndGrantOwner(t, &s, &alice, container)

	denied, missing := httptest.NewRecorder(), httptest.NewRecorder()
	rawRequest(&s, http.MethodGet, filePath(fileID), bob.Token, nil, denied)
	expectFileStatus(t, denied, http.StatusNotFound)
	rawRequest(&s, http.MethodGet, "/files/999999", bob.Token, nil, missing)
	expectFileStatus(t, missing, http.StatusNotFound)
	if !bytes.Equal(denied.Body.Bytes(), missing.Body.Bytes()) {
		t.Fatal("missing and inaccessible files returned different bodies")
	}
	for _, path := range []string{"/files/abc", "/files/0"} {
		rec := httptest.NewRecorder()
		rawRequest(&s, http.MethodGet, path, bob.Token, nil, rec)
		expectFileStatus(t, rec, http.StatusBadRequest)
	}
}

func TestGrantAndShare(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	fileID := uploadAndGrantOwner(t, &s, &alice, container)

	rec := httptest.NewRecorder()
	grantForTest(t, &s, &alice, &bob, fileID, rec)
	expectFileStatus(t, rec, http.StatusCreated)
	assertDownload(t, &s, &bob, fileID, container)

	rec = httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/access?file_id="+strconv.FormatInt(fileID, 10), bob.Token, nil, rec)
	expectFileStatus(t, rec, http.StatusOK)
	var response api.AccessResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	grant := testGrant(&alice, &bob)
	want := api.AccessItem{
		FileID: fileID, RecipientKeyID: grant.RecipientKeyID, SenderKeyID: grant.SenderKeyID,
		EphemeralPub: grant.EphemeralPub, WrapNonce: grant.WrapNonce, CipherDEK: grant.CipherDEK,
		Signature: grant.Signature,
	}
	if !reflect.DeepEqual(response.Items, []api.AccessItem{want}) {
		t.Fatalf("unexpected access items: %+v", response.Items)
	}
}

func TestGrantOnlyOwner(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	fileID := uploadAndGrantOwner(t, &s, &alice, container)

	rec := httptest.NewRecorder()
	grantForTest(t, &s, &bob, &bob, fileID, rec)
	expectFileStatus(t, rec, http.StatusNotFound)
	assertNoAccess(t, &s, &bob, fileID)
}

func TestGrantDuplicate(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	var fileID int64
	uploadForTest(t, &s, &alice, container, &fileID)

	for _, want := range []int{http.StatusCreated, http.StatusConflict} {
		rec := httptest.NewRecorder()
		grantForTest(t, &s, &alice, &bob, fileID, rec)
		expectFileStatus(t, rec, want)
	}
}

func TestGrantRejected(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	var fileID int64
	uploadForTest(t, &s, &alice, container, &fileID)

	foreignSender, shortCipher, unknownRecipient := testGrant(&bob, &bob), testGrant(&alice, &bob), testGrant(&alice, &bob)
	shortCipher.CipherDEK = shortCipher.CipherDEK[:47]
	unknownRecipient.RecipientKeyID[0] ^= 1
	tests := []struct {
		name               string
		grants             []api.Grant
		deprecateRecipient bool
	}{
		{"foreign sender", []api.Grant{foreignSender}, false},
		{"short ciphertext", []api.Grant{shortCipher}, false},
		{"empty grants", []api.Grant{}, false},
		{"unknown recipient", []api.Grant{unknownRecipient}, false},
		{"deprecated recipient", []api.Grant{testGrant(&alice, &bob)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.deprecateRecipient {
				if _, err := s.DB.Exec("UPDATE user_keys SET status = 'DEPRECATED' WHERE key_id = ?", bob.Bundle.KeyID[:]); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := s.DB.Exec("UPDATE user_keys SET status = 'ACTIVE' WHERE key_id = ?", bob.Bundle.KeyID[:]); err != nil {
						t.Error(err)
					}
				})
			}
			rec := httptest.NewRecorder()
			doRequest(&s, http.MethodPost, filePath(fileID)+"/access", alice.Token, api.GrantRequest{Grants: tt.grants}, rec)
			expectFileStatus(t, rec, http.StatusBadRequest)
			assertNoAccess(t, &s, &bob, fileID)
		})
	}
}

func TestGrantAtomic(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	var fileID int64
	uploadForTest(t, &s, &alice, container, &fileID)

	valid, unknown := testGrant(&alice, &bob), testGrant(&alice, &bob)
	unknown.RecipientKeyID[0] ^= 1
	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, filePath(fileID)+"/access", alice.Token,
		api.GrantRequest{Grants: []api.Grant{valid, unknown}}, rec)
	expectFileStatus(t, rec, http.StatusBadRequest)
	assertNoAccess(t, &s, &bob, fileID)
}

func TestListFiles(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	fileID := uploadAndGrantOwner(t, &s, &alice, container)

	list := func(user *testUser) []api.FileInfo {
		t.Helper()
		rec := httptest.NewRecorder()
		doRequest(&s, http.MethodGet, "/files", user.Token, nil, rec)
		expectFileStatus(t, rec, http.StatusOK)
		var response api.FileListResponse
		if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		return response.Files
	}
	aliceFiles := list(&alice)
	if len(aliceFiles) != 1 || aliceFiles[0].FileID != fileID || aliceFiles[0].OwnerLogin != alice.Login ||
		aliceFiles[0].SizeBytes != int64(len(container)) {
		t.Fatalf("unexpected owner file list: %+v", aliceFiles)
	}
	if files := list(&bob); files == nil || len(files) != 0 {
		t.Fatalf("unshared file list = %#v, want empty array", files)
	}
	rec := httptest.NewRecorder()
	grantForTest(t, &s, &alice, &bob, fileID, rec)
	expectFileStatus(t, rec, http.StatusCreated)
	if files := list(&bob); len(files) != 1 || files[0] != aliceFiles[0] {
		t.Fatalf("unexpected shared file list: %+v", files)
	}
}

func TestMyAccessFilters(t *testing.T) {
	var s Server
	newFileServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)
	var container []byte
	containerForTest(t, alice.Bundle.KeyID, 32, &container)
	var ids [2]int64
	for i := range ids {
		uploadForTest(t, &s, &alice, container, &ids[i])
		rec := httptest.NewRecorder()
		grantForTest(t, &s, &alice, &bob, ids[i], rec)
		expectFileStatus(t, rec, http.StatusCreated)
	}
	var otherKey [16]byte
	if _, err := rand.Read(otherKey[:]); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path string
		want []int64
	}{
		{"/access", ids[:]},
		{"/access?file_id=" + strconv.FormatInt(ids[0], 10), ids[:1]},
		{"/access?key_id=" + hex.EncodeToString(bob.Bundle.KeyID[:]), ids[:]},
		{"/access?key_id=" + hex.EncodeToString(otherKey[:]), []int64{}},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		doRequest(&s, http.MethodGet, tt.path, bob.Token, nil, rec)
		expectFileStatus(t, rec, http.StatusOK)
		var response api.AccessResponse
		if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		if response.Items == nil || len(response.Items) != len(tt.want) {
			t.Fatalf("%s returned %#v, want file IDs %v", tt.path, response.Items, tt.want)
		}
		for i, item := range response.Items {
			if item.FileID != tt.want[i] {
				t.Fatalf("%s item %d file ID = %d, want %d", tt.path, i, item.FileID, tt.want[i])
			}
		}
	}
	for _, path := range []string{"/access?key_id=zz", "/access?file_id=x"} {
		rec := httptest.NewRecorder()
		doRequest(&s, http.MethodGet, path, bob.Token, nil, rec)
		expectFileStatus(t, rec, http.StatusBadRequest)
	}
}
