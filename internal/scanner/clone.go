package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

// CloneOptions captures minimal clone inputs.
type CloneOptions struct {
	RepoURL string
	Branch  string
	Commit  string
}

// ShallowClone clones a repository shallowly into a temp directory and returns the path.
func ShallowClone(opts CloneOptions) (string, error) {
	if opts.RepoURL == "" {
		return "", errors.New("repo url required")
	}
	workdir, err := os.MkdirTemp("", "scanrepo-*")
	if err != nil {
		return "", err
	}
	depth := 1
	branch := plumbing.NewBranchReferenceName(zeroIfEmpty(opts.Branch, "main"))
	_, err = git.PlainClone(workdir, false, &git.CloneOptions{
		URL:           opts.RepoURL,
		Depth:         depth,
		SingleBranch:  true,
		ReferenceName: branch,
	})
	if err != nil {
		_ = os.RemoveAll(workdir)
		return "", fmt.Errorf("clone error: %w", err)
	}
	// Optionally checkout specific commit if provided
	if opts.Commit != "" {
		repo, err := git.PlainOpen(workdir)
		if err != nil {
			_ = os.RemoveAll(workdir)
			return "", err
		}
		wt, err := repo.Worktree()
		if err != nil {
			_ = os.RemoveAll(workdir)
			return "", err
		}
		if err := wt.Checkout(&git.CheckoutOptions{Hash: plumbing.NewHash(opts.Commit)}); err != nil {
			_ = os.RemoveAll(workdir)
			return "", fmt.Errorf("checkout commit: %w", err)
		}
	}
	return filepath.Clean(workdir), nil
}

// CleanupRepo removes the cloned repository directory.
func CleanupRepo(path string) {
	if path == "" {
		return
	}
	_ = os.RemoveAll(path)
}

func zeroIfEmpty(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// tiny sleep used by placeholder scanners to simulate work deterministically
func wait(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }

