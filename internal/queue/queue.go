package queue

import (
	"log"
	"time"

	"github.com/user/github-security-bot/internal/scanner"
)

type Job struct {
	ScanID  string
	RepoURL string
	Options any
	Branch  string
	Commit  string
}

type Result struct {
	ScanID     string
	Aggregated scanner.Aggregated
}

type ScannerQueue struct {
	jobs    chan Job
	results chan Result
}

func NewScannerQueue(concurrency int) *ScannerQueue {
	q := &ScannerQueue{
		jobs:    make(chan Job, 1024),
		results: make(chan Result, 1024),
	}
	for i := 0; i < max(1, concurrency); i++ {
		go q.worker(i)
	}
	return q
}

func (q *ScannerQueue) Enqueue(j Job) { q.jobs <- j }

func (q *ScannerQueue) Results() <-chan Result { return q.results }

func (q *ScannerQueue) worker(id int) {
	for j := range q.jobs {
		log.Printf("worker %d: processing scan %s for repo %s", id, j.ScanID, j.RepoURL)
		// Execute real clone + placeholder scanners
		_ = id
		agg := RunJob(j)
		q.results <- Result{ScanID: j.ScanID, Aggregated: agg}
	}
}

func stage(d time.Duration) { time.Sleep(d) }

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
