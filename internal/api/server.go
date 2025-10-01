package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/user/github-security-bot/internal/queue"
)

// Server implements http.Handler and hosts the API.
type Server struct {
	store       *store
	queue       *queue.ScannerQueue
	rateLimiter *tokenBucketLimiter
}

// NewServer constructs the API server with in-memory components.
func NewServer() http.Handler {
	s := &Server{
		store: newStore(),
		queue: queue.NewScannerQueue(2),
	}
	s.rateLimiter = newTokenBucketLimiter(20, 5) // per IP

	// Start worker that processes jobs and updates store
	go func() {
		for res := range s.queue.Results() {
			s.store.setAggregatedResult(res)
		}
	}()

	return s.routes()
}

// routes wires handlers and middleware.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/scans", s.withLimit(s.handleScans))
	mux.HandleFunc("/api/v1/scans/", s.withLimit(s.handleScanByID))

	return withCommon(mux)
}

func withCommon(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withLimit(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !s.rateLimiter.Allow(ip) {
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"code":        "RATE_LIMIT_EXCEEDED",
					"message":     "Rate limit exceeded. Try again later.",
					"retry_after": 1,
					"limit":       s.rateLimiter.capacity,
				},
			})
			return
		}
		h(w, r)
	}
}

func clientIP(r *http.Request) string {
	if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
		parts := strings.Split(xf, ",")
		return strings.TrimSpace(parts[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Handlers
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req CreateScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(errorObj("BAD_REQUEST", "invalid json"))
			return
		}
		scan := s.store.createScan(req)
		// enqueue job
		s.queue.Enqueue(queue.Job{ScanID: scan.ID, RepoURL: req.Repository.URL, Branch: req.Repository.Branch, Commit: req.Repository.Commit, Options: req.ScanOptions})
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(CreateScanResponse{
			ScanID:    scan.ID,
			Status:    scan.Status,
			CreatedAt: scan.CreatedAt,
			Links: Links{
				Self:    "/api/v1/scans/" + scan.ID,
				Status:  "/api/v1/scans/" + scan.ID + "/status",
				Results: "/api/v1/scans/" + scan.ID + "/results",
			},
		})
	case http.MethodGet:
		list := s.store.listScans()
		_ = json.NewEncoder(w).Encode(list)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleScanByID(w http.ResponseWriter, r *http.Request) {
	// path forms: /api/v1/scans/{id}, /api/v1/scans/{id}/status, /api/v1/scans/{id}/results
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/scans/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	id := parts[0]
	if len(parts) == 1 { // details
		scan, ok := s.store.getScan(id)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(errorObj("NOT_FOUND", "scan not found"))
			return
		}
		_ = json.NewEncoder(w).Encode(scan)
		return
	}
	switch parts[1] {
	case "status":
		status, ok := s.store.getStatus(id)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(errorObj("NOT_FOUND", "scan not found"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"scan_id": id, "status": status})
	case "results":
		res, ok := s.store.getResults(id)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(errorObj("NOT_FOUND", "results not available"))
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// In-memory store
type store struct {
	mu      sync.RWMutex
	scans   map[string]Scan
	results map[string]ResultsResponse
}

func newStore() *store {
	return &store{scans: make(map[string]Scan), results: make(map[string]ResultsResponse)}
}

func (s *store) createScan(req CreateScanRequest) Scan {
	id := generateID()
	scan := Scan{
		ID:         id,
		Status:     "queued",
		CreatedAt:  time.Now().UTC(),
		Repository: req.Repository,
		Options:    req.ScanOptions,
	}
	s.mu.Lock()
	s.scans[id] = scan
	s.mu.Unlock()
	return scan
}

func (s *store) setStatus(id, status string) {
	s.mu.Lock()
	if scan, ok := s.scans[id]; ok {
		scan.Status = status
		s.scans[id] = scan
	}
	s.mu.Unlock()
}

func (s *store) setResult(r queue.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if scan, ok := s.scans[r.ScanID]; ok {
		scan.Status = "completed"
		s.scans[r.ScanID] = scan
	}
	s.results[r.ScanID] = mockResults(r.ScanID)
}

func (s *store) setAggregatedResult(r queue.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if scan, ok := s.scans[r.ScanID]; ok {
		scan.Status = "completed"
		s.scans[r.ScanID] = scan
	}
	s.results[r.ScanID] = ResultsResponse{
		ScanID:  r.ScanID,
		Status:  "completed",
		Summary: r.Aggregated.Summary,
		Runs:    r.Aggregated.Runs,
	}
}

func (s *store) getScan(id string) (Scan, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.scans[id]
	return v, ok
}

func (s *store) getStatus(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.scans[id]
	if !ok {
		return "", false
	}
	return v.Status, true
}

func (s *store) getResults(id string) (ResultsResponse, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.results[id]
	return v, ok
}

func (s *store) listScans() []Scan {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := make([]Scan, 0, len(s.scans))
	for _, sc := range s.scans {
		list = append(list, sc)
	}
	return list
}

// Simple ID generator (time-based)
func generateID() string {
	return strings.ReplaceAll(time.Now().UTC().Format("20060102T150405.000000000"), ".", "")
}

// Rate limiter
type tokenBucketLimiter struct {
	capacity int
	refill   int // tokens per second
	mu       sync.Mutex
	buckets  map[string]*bucket
}

type bucket struct {
	tokens     float64
	lastRefill time.Time
}

func newTokenBucketLimiter(capacity, refillRatePerSec int) *tokenBucketLimiter {
	return &tokenBucketLimiter{
		capacity: capacity,
		refill:   refillRatePerSec,
		buckets:  make(map[string]*bucket),
	}
}

func (l *tokenBucketLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucket{tokens: float64(l.capacity - 1), lastRefill: time.Now()}
		return true
	}
	now := time.Now()
	delta := now.Sub(b.lastRefill).Seconds()
	b.tokens = minFloat(float64(l.capacity), b.tokens+delta*float64(l.refill))
	b.lastRefill = now
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true
	}
	return false
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
