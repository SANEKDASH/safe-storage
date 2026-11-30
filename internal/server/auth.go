package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
)

type ctxKey int

const userIDKey ctxKey = 1

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte("unauthorized"))
}

// requireAuth accepts only requests with a valid token whose session_version
// still matches the database. The user id is stored in the request context.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			writeUnauthorized(w)
			return
		}

		var userID, tokenVersion int64
		if err := ParseToken(s.Secret, token, &userID, &tokenVersion); err != nil {
			writeUnauthorized(w)
			return
		}

		var dbVersion int64
		err := s.DB.QueryRowContext(r.Context(), "SELECT session_version FROM users WHERE id = ?", userID).Scan(&dbVersion)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeUnauthorized(w)
			} else {
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
			return
		}

		if tokenVersion != dbVersion {
			writeUnauthorized(w)
			return
		}

		ctx := context.WithValue(r.Context(), userIDKey, userID)
		next(w, r.WithContext(ctx))
	}
}

// userIDFromRequest reads the user id stored by requireAuth.
// It returns false if the request did not pass through requireAuth.
func userIDFromRequest(r *http.Request, out *int64) bool {
	id, ok := r.Context().Value(userIDKey).(int64)
	if ok {
		*out = id
	}
	return ok
}
