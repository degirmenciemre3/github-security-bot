package queue

import (
	"log"
	"sync"

	"github.com/user/github-security-bot/internal/scanner"
)

// ScanTypes is the subset selector coming from API options
type ScanTypes struct {
	Types []string
}

// RunJob clones the repo and runs selected scanners, returning whether stored results should be updated.
func RunJob(j Job) scanner.Aggregated {
	path, err := scanner.ShallowClone(scanner.CloneOptions{RepoURL: j.RepoURL, Branch: j.Branch, Commit: j.Commit})
	if err != nil {
		log.Printf("clone failed for %s: %v", j.RepoURL, err)
		return scanner.Aggregated{Summary: map[string]any{"error": "clone_failed"}}
	}
	defer scanner.CleanupRepo(path)

	selected := map[string]bool{}
	if st, ok := j.Options.(map[string]any); ok {
		if tt, ok := st["scan_types"].([]any); ok {
			for _, v := range tt {
				if s, ok := v.(string); ok {
					selected[s] = true
				}
			}
		}
	}
	if len(selected) == 0 { // default all
		selected = map[string]bool{"sast": true, "sca": true, "secrets": true, "container": true}
	}

	outs := make([]scanner.ScanOutput, 0, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	add := func(o scanner.ScanOutput) { mu.Lock(); outs = append(outs, o); mu.Unlock() }

	if selected["sast"] {
		wg.Add(1)
		go func() { defer wg.Done(); add(scanner.RunSAST(path)) }()
	}
	if selected["sca"] {
		wg.Add(1)
		go func() { defer wg.Done(); add(scanner.RunSCA(path)) }()
	}
	if selected["secrets"] {
		wg.Add(1)
		go func() { defer wg.Done(); add(scanner.RunSecrets(path)) }()
	}
	if selected["container"] {
		wg.Add(1)
		go func() { defer wg.Done(); add(scanner.RunContainer(path)) }()
	}
	wg.Wait()

	return scanner.Aggregate(outs)
}

