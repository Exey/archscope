package evolution

// RememberHead notes what repo has checked out now and returns a function that
// goes back to it. A review switches to the reviewed branch, or detaches on its
// commit; the user's own checkout must not be left there afterwards. Restoring
// follows the same rule as switching: never over uncommitted changes.
func RememberHead(repo string) (restore func(log func(string))) {
	branch, err := git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
	onBranch := err == nil && branch != ""
	sha, _ := git(repo, "rev-parse", "--verify", "--quiet", "HEAD")
	return func(log func(string)) {
		now, _ := git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
		nowSHA, _ := git(repo, "rev-parse", "--verify", "--quiet", "HEAD")
		back := branch
		if onBranch && now == branch {
			return
		}
		if !onBranch {
			if sha == "" || (now == "" && nowSHA == sha) {
				return
			}
			back = sha
		}
		if dirtyTracked(repo) {
			log("git: uncommitted changes — staying here; go back with: git checkout " + back)
			return
		}
		if _, err := git(repo, "checkout", "-q", back); err != nil {
			log("git: could not return to " + back + " (" + shortErr(err) + ")")
			return
		}
		log("git: returned to " + back)
	}
}
