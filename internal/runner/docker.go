package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/policy"
)

// ErrAccessDenied signals a runtime authorization denial (e.g. a targeted container
// does not belong to any allowlisted Compose stack) so callers can record an audit deny.
var ErrAccessDenied = errors.New("access denied")

// Narrow Go template for `docker ps --format` that emits only the fields needed for
// allowlist filtering and stack attribution, avoiding oversized Labels/Mounts blobs.
const dockerPSJSONFormat = `{"ID":{{json .ID}},"Names":{{json .Names}},"Image":{{json .Image}},"State":{{json .State}},"Status":{{json .Status}},"Project":{{json (.Label "com.docker.compose.project")}},"WorkingDir":{{json (.Label "com.docker.compose.project.working_dir")}},"Service":{{json (.Label "com.docker.compose.service")}}}`

// rawDockerPSRow matches both dockerPSJSONFormat and minimal docker ps JSON outputs.
type rawDockerPSRow struct {
	ID         string `json:"ID"`
	Names      string `json:"Names"`
	Image      string `json:"Image"`
	State      string `json:"State"`
	Status     string `json:"Status"`
	Project    string `json:"Project"`
	WorkingDir string `json:"WorkingDir"`
	Service    string `json:"Service"`
}

type dockerPSRow struct {
	ID     string `json:"ID"`
	Names  string `json:"Names"`
	Image  string `json:"Image"`
	State  string `json:"State"`
	Status string `json:"Status"`
	Stack  string `json:"Stack,omitempty"`
}

// ComposeProject represents a stack directory under Unraid's compose.manager plugin.
type ComposeProject struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Path        string `json:"path"`
}

// DiscoveredContainer describes a container reported by the local Docker daemon.
type DiscoveredContainer struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Image      string `json:"image"`
	State      string `json:"state"`
	Status     string `json:"status"`
	Project    string `json:"project,omitempty"`
	WorkingDir string `json:"working_dir,omitempty"`
	Service    string `json:"service,omitempty"`
	Stack      string `json:"stack,omitempty"`
}

// DiscoveredStack groups containers belonging to a Compose Manager project or Docker Compose label.
type DiscoveredStack struct {
	Name           string                `json:"name"`
	DisplayName    string                `json:"display_name"`
	Project        string                `json:"project,omitempty"`
	Source         string                `json:"source"` // "compose_manager" or "docker_label"
	State          string                `json:"state"`  // "running", "partial", "stopped", "down"
	RunningCount   int                   `json:"running_count"`
	ContainerCount int                   `json:"container_count"`
	Containers     []DiscoveredContainer `json:"containers"`
}

// DockerDiscovery is the structured inventory returned to the WebGUI and CLI.
type DockerDiscovery struct {
	DockerAvailable      bool                  `json:"docker_available"`
	Stacks               []DiscoveredStack     `json:"stacks"`
	StandaloneContainers []DiscoveredContainer `json:"standalone_containers"`
	AllContainers        []DiscoveredContainer `json:"all_containers"`
}

// DockerStatusContainer is one container entry in `docker status`.
type DockerStatusContainer struct {
	ID     string `json:"id,omitempty"`
	Name   string `json:"name"`
	Image  string `json:"image,omitempty"`
	State  string `json:"state"`
	Status string `json:"status"`
	Stack  string `json:"stack,omitempty"`
}

// DockerStatusStack is one allowlisted stack entry in `docker status`.
type DockerStatusStack struct {
	Name           string                  `json:"name"`
	DisplayName    string                  `json:"display_name,omitempty"`
	Project        string                  `json:"project,omitempty"`
	State          string                  `json:"state"` // "running", "partial", "stopped", "down", "not_found"
	RunningCount   int                     `json:"running_count"`
	ContainerCount int                     `json:"container_count"`
	Containers     []DockerStatusContainer `json:"containers"`
}

// DockerStatusReport is the agent-first health summary emitted by `docker status [--json]`.
type DockerStatusReport struct {
	Stacks     []DockerStatusStack     `json:"stacks"`
	Containers []DockerStatusContainer `json:"containers"`
}

// DiscoverComposeProjects scans Unraid's compose.manager projects directory (read-only)
// and returns valid project folders alongside their optional friendly `name` file.
func DiscoverComposeProjects(composeDir string) []ComposeProject {
	if composeDir == "" {
		return []ComposeProject{}
	}
	entries, err := os.ReadDir(composeDir)
	if err != nil {
		return []ComposeProject{}
	}
	projects := make([]ComposeProject, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		dirName := entry.Name()
		if err := config.ValidateStackName(dirName); err != nil {
			continue
		}
		fullPath := filepath.Join(composeDir, dirName)
		if !looksLikeComposeProject(fullPath) {
			continue
		}
		display := readFriendlyStackName(filepath.Join(fullPath, "name"))
		if display == "" {
			display = dirName
		}
		projects = append(projects, ComposeProject{
			Name:        dirName,
			DisplayName: display,
			Path:        filepath.Clean(fullPath),
		})
	}
	sort.Slice(projects, func(i, j int) bool {
		return strings.ToLower(projects[i].Name) < strings.ToLower(projects[j].Name)
	})
	return projects
}

func looksLikeComposeProject(dir string) bool {
	candidates := []string{
		"docker-compose.yml",
		"docker-compose.yaml",
		"compose.yml",
		"compose.yaml",
		"name",
	}
	for _, f := range candidates {
		if st, err := os.Stat(filepath.Join(dir, f)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func readFriendlyStackName(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > 256 {
		data = data[:256]
	}
	s := strings.TrimSpace(string(data))
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// containerMatchesStack reports whether a container with the given Docker Compose labels
// belongs to `stack`, matching either the Compose Manager project working directory
// (`<composeProjectsDir>/<stack>`) or the `com.docker.compose.project` label.
func containerMatchesStack(projectLabel, workingDir, stack, composeProjectsDir string) bool {
	if stack == "" {
		return false
	}
	if projectLabel != "" && projectLabel == stack {
		return true
	}
	if workingDir != "" && composeProjectsDir != "" {
		expectedDir := filepath.Clean(filepath.Join(composeProjectsDir, stack))
		if filepath.Clean(workingDir) == expectedDir {
			return true
		}
	}
	return false
}

// canonicalStackForContainer determines the canonical stack identifier for a container:
// preferring the Compose Manager project folder name when `workingDir` lies directly under
// `composeProjectsDir`, and falling back to `com.docker.compose.project`.
func canonicalStackForContainer(projectLabel, workingDir, composeProjectsDir string) string {
	if workingDir != "" && composeProjectsDir != "" {
		cleanBase := filepath.Clean(composeProjectsDir)
		cleanWork := filepath.Clean(workingDir)
		if filepath.Dir(cleanWork) == cleanBase {
			base := filepath.Base(cleanWork)
			if err := config.ValidateStackName(base); err == nil {
				return base
			}
		}
	}
	if projectLabel != "" {
		return projectLabel
	}
	return ""
}

func parseDockerPSLines(data []byte) ([]rawDockerPSRow, error) {
	rows := make([]rawDockerPSRow, 0)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row rawDockerPSRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse docker ps output: %w", err)
	}
	return rows, nil
}

func splitContainerNames(raw string) []string {
	parts := strings.Split(raw, ",")
	names := make([]string, 0, len(parts))
	for _, p := range parts {
		n := strings.TrimPrefix(strings.TrimSpace(p), "/")
		if n != "" {
			names = append(names, n)
		}
	}
	return names
}

func queryDockerPS(ctx context.Context, all bool, stderrBuf *bytes.Buffer) ([]rawDockerPSRow, int, error) {
	binPath, err := resolveSafeBinary("docker")
	if err != nil {
		return nil, 127, err
	}
	args := []string{"ps"}
	if all {
		args = append(args, "-a")
	}
	args = append(args, "--format", dockerPSJSONFormat)

	cmd := exec.CommandContext(ctx, binPath, args...)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	if stderrBuf != nil {
		cmd.Stderr = stderrBuf
	}
	cmd.Env = []string{"PATH=" + safePath, "LANG=C.UTF-8"}

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, 124, context.DeadlineExceeded
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, exitErr.ExitCode(), err
		}
		return nil, 1, err
	}

	rows, err := parseDockerPSLines(outBuf.Bytes())
	if err != nil {
		return nil, 1, err
	}
	return rows, 0, nil
}

// DiscoverDocker merges live Docker containers (`docker ps -a`) with Compose Manager
// stack folders on disk so the WebGUI can show running, stopped, and `down` stacks.
func DiscoverDocker(ctx context.Context, paths config.Paths) DockerDiscovery {
	composeProjects := DiscoverComposeProjects(paths.ComposeProjectsDir)
	rows, code, err := queryDockerPS(ctx, true, nil)
	dockerOK := err == nil && code == 0
	return buildDockerDiscovery(dockerOK, rows, composeProjects, paths.ComposeProjectsDir)
}

func buildDockerDiscovery(dockerOK bool, rows []rawDockerPSRow, composeProjects []ComposeProject, composeDir string) DockerDiscovery {
	stackMap := make(map[string]*DiscoveredStack, len(composeProjects))
	for _, cp := range composeProjects {
		stackMap[cp.Name] = &DiscoveredStack{
			Name:        cp.Name,
			DisplayName: cp.DisplayName,
			Source:      "compose_manager",
			State:       "down",
			Containers:  []DiscoveredContainer{},
		}
	}

	allContainers := make([]DiscoveredContainer, 0, len(rows))
	standalone := make([]DiscoveredContainer, 0)

	for _, row := range rows {
		names := splitContainerNames(row.Names)
		primaryName := row.Names
		if len(names) > 0 {
			primaryName = names[0]
		}
		stackName := canonicalStackForContainer(row.Project, row.WorkingDir, composeDir)
		dc := DiscoveredContainer{
			ID:         row.ID,
			Name:       primaryName,
			Image:      row.Image,
			State:      strings.ToLower(strings.TrimSpace(row.State)),
			Status:     row.Status,
			Project:    row.Project,
			WorkingDir: row.WorkingDir,
			Service:    row.Service,
			Stack:      stackName,
		}
		allContainers = append(allContainers, dc)

		if stackName == "" {
			standalone = append(standalone, dc)
			continue
		}
		st, ok := stackMap[stackName]
		if !ok {
			st = &DiscoveredStack{
				Name:        stackName,
				DisplayName: stackName,
				Project:     row.Project,
				Source:      "docker_label",
				Containers:  []DiscoveredContainer{},
			}
			stackMap[stackName] = st
		}
		if st.Project == "" && row.Project != "" {
			st.Project = row.Project
		}
		st.Containers = append(st.Containers, dc)
	}

	stacks := make([]DiscoveredStack, 0, len(stackMap))
	for _, st := range stackMap {
		sort.Slice(st.Containers, func(i, j int) bool {
			return strings.ToLower(st.Containers[i].Name) < strings.ToLower(st.Containers[j].Name)
		})
		running := 0
		for _, c := range st.Containers {
			if c.State == "running" {
				running++
			}
		}
		st.RunningCount = running
		st.ContainerCount = len(st.Containers)
		st.State = computeStackState(running, len(st.Containers))
		stacks = append(stacks, *st)
	}
	sort.Slice(stacks, func(i, j int) bool {
		return strings.ToLower(stacks[i].Name) < strings.ToLower(stacks[j].Name)
	})
	sort.Slice(standalone, func(i, j int) bool {
		return strings.ToLower(standalone[i].Name) < strings.ToLower(standalone[j].Name)
	})
	sort.Slice(allContainers, func(i, j int) bool {
		return strings.ToLower(allContainers[i].Name) < strings.ToLower(allContainers[j].Name)
	})

	return DockerDiscovery{
		DockerAvailable:      dockerOK,
		Stacks:               stacks,
		StandaloneContainers: standalone,
		AllContainers:        allContainers,
	}
}

func computeStackState(running, total int) string {
	switch {
	case total == 0:
		return "down"
	case running == total:
		return "running"
	case running > 0:
		return "partial"
	default:
		return "stopped"
	}
}

func (r *Runner) verifyContainerInAllowedStacks(ctx context.Context, id config.Identity, container string) error {
	if len(id.Capabilities.Docker.AllowedStacks) == 0 {
		return fmt.Errorf("%w: container %q is not in %s's allowed_containers list", ErrAccessDenied, container, id.Username)
	}
	binPath, err := resolveSafeBinary("docker")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, binPath, "inspect", "--", container)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Env = []string{"PATH=" + safePath, "LANG=C.UTF-8"}
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
		}
		// Fail closed without acting as a container-existence oracle for non-allowlisted names.
		return fmt.Errorf("%w: container %q does not belong to any allowed stack for %s", ErrAccessDenied, container, id.Username)
	}

	var items []struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(outBuf.Bytes(), &items); err != nil || len(items) != 1 {
		return fmt.Errorf("%w: could not verify stack membership for container %q", ErrAccessDenied, container)
	}
	labels := items[0].Config.Labels
	project := labels["com.docker.compose.project"]
	workingDir := labels["com.docker.compose.project.working_dir"]
	for _, stack := range id.Capabilities.Docker.AllowedStacks {
		if containerMatchesStack(project, workingDir, stack, r.Paths.ComposeProjectsDir) {
			return nil
		}
	}
	return fmt.Errorf("%w: container %q does not belong to any allowed stack for %s", ErrAccessDenied, container, id.Username)
}

func (r *Runner) runDockerPS(ctx context.Context, id config.Identity, plan *policy.Plan) (int, error) {
	var stderrBuf bytes.Buffer
	rows, code, err := queryDockerPS(ctx, plan.DockerAll, &stderrBuf)
	if stderrBuf.Len() > 0 {
		_, _ = r.Stderr.Write(stderrBuf.Bytes())
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 124, fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
		}
		if code != 0 && code != 127 {
			return code, nil
		}
		return code, err
	}

	composeProjects := DiscoverComposeProjects(r.Paths.ComposeProjectsDir)
	filtered := filterDockerPSRows(id, rows, plan.DockerAll, composeProjects, r.Paths.ComposeProjectsDir)

	if plan.JSONOutput {
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(filtered); err != nil {
			return 1, err
		}
		return 0, nil
	}

	fmt.Fprintln(r.Stdout, "CONTAINER ID\tNAME\tIMAGE\tSTATE\tSTATUS\tSTACK")
	for _, row := range filtered {
		stackCol := row.Stack
		if stackCol == "" {
			stackCol = "-"
		}
		fmt.Fprintf(r.Stdout, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID, row.Names, row.Image, row.State, row.Status, stackCol)
	}
	return 0, nil
}

func filterDockerPSRows(id config.Identity, rows []rawDockerPSRow, includeAll bool, composeProjects []ComposeProject, composeDir string) []dockerPSRow {
	allowedContainers := id.Capabilities.Docker.AllowedContainers
	allowedStacks := id.Capabilities.Docker.AllowedStacks

	seenContainers := make(map[string]bool, len(allowedContainers))
	seenStacks := make(map[string]bool, len(allowedStacks))
	filtered := make([]dockerPSRow, 0)

	for _, row := range rows {
		names := splitContainerNames(row.Names)
		matched := false
		for _, n := range names {
			if slices.Contains(allowedContainers, n) {
				matched = true
				seenContainers[n] = true
			}
		}
		matchedStack := ""
		for _, stack := range allowedStacks {
			if containerMatchesStack(row.Project, row.WorkingDir, stack, composeDir) {
				matched = true
				seenStacks[stack] = true
				if matchedStack == "" {
					matchedStack = stack
				}
			}
		}
		if !matched {
			continue
		}
		if matchedStack == "" {
			matchedStack = canonicalStackForContainer(row.Project, row.WorkingDir, composeDir)
		}
		filtered = append(filtered, dockerPSRow{
			ID:     row.ID,
			Names:  row.Names,
			Image:  row.Image,
			State:  row.State,
			Status: row.Status,
			Stack:  matchedStack,
		})
	}

	if includeAll {
		composeMap := make(map[string]ComposeProject, len(composeProjects))
		for _, cp := range composeProjects {
			composeMap[cp.Name] = cp
		}
		for _, stack := range allowedStacks {
			if seenStacks[stack] {
				continue
			}
			if _, ok := composeMap[stack]; ok {
				filtered = append(filtered, dockerPSRow{
					ID:     "-",
					Names:  stack + " (stack)",
					Image:  "-",
					State:  "down",
					Status: "Stack defined in compose.manager; no containers present",
					Stack:  stack,
				})
			} else {
				filtered = append(filtered, dockerPSRow{
					ID:     "-",
					Names:  stack + " (stack)",
					Image:  "-",
					State:  "not_found",
					Status: "Stack not found in Docker or compose.manager",
					Stack:  stack,
				})
			}
		}
		for _, c := range allowedContainers {
			if seenContainers[c] {
				continue
			}
			filtered = append(filtered, dockerPSRow{
				ID:     "-",
				Names:  c,
				Image:  "-",
				State:  "not_found",
				Status: "Container not found in Docker",
			})
		}
	}

	return filtered
}

func (r *Runner) runDockerStatus(ctx context.Context, id config.Identity, plan *policy.Plan) (int, error) {
	var stderrBuf bytes.Buffer
	rows, code, err := queryDockerPS(ctx, true, &stderrBuf)
	if stderrBuf.Len() > 0 {
		_, _ = r.Stderr.Write(stderrBuf.Bytes())
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 124, fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
		}
		if code != 0 && code != 127 {
			return code, nil
		}
		return code, err
	}

	composeProjects := DiscoverComposeProjects(r.Paths.ComposeProjectsDir)
	report := buildDockerStatusReport(id, rows, composeProjects, r.Paths.ComposeProjectsDir)

	if plan.JSONOutput {
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return 1, err
		}
		return 0, nil
	}

	writeDockerStatusText(r.Stdout, report)
	return 0, nil
}

func buildDockerStatusReport(id config.Identity, rows []rawDockerPSRow, composeProjects []ComposeProject, composeDir string) DockerStatusReport {
	composeMap := make(map[string]ComposeProject, len(composeProjects))
	for _, cp := range composeProjects {
		composeMap[cp.Name] = cp
	}

	stacks := make([]DockerStatusStack, 0, len(id.Capabilities.Docker.AllowedStacks))
	for _, stackName := range id.Capabilities.Docker.AllowedStacks {
		cp, inCompose := composeMap[stackName]
		displayName := stackName
		if inCompose && cp.DisplayName != "" {
			displayName = cp.DisplayName
		}
		st := DockerStatusStack{
			Name:        stackName,
			DisplayName: displayName,
			Containers:  []DockerStatusContainer{},
		}
		running := 0
		for _, row := range rows {
			if !containerMatchesStack(row.Project, row.WorkingDir, stackName, composeDir) {
				continue
			}
			names := splitContainerNames(row.Names)
			primary := row.Names
			if len(names) > 0 {
				primary = names[0]
			}
			state := strings.ToLower(strings.TrimSpace(row.State))
			if state == "running" {
				running++
			}
			if st.Project == "" && row.Project != "" {
				st.Project = row.Project
			}
			st.Containers = append(st.Containers, DockerStatusContainer{
				ID:     row.ID,
				Name:   primary,
				Image:  row.Image,
				State:  state,
				Status: row.Status,
				Stack:  stackName,
			})
		}
		sort.Slice(st.Containers, func(i, j int) bool {
			return strings.ToLower(st.Containers[i].Name) < strings.ToLower(st.Containers[j].Name)
		})
		st.RunningCount = running
		st.ContainerCount = len(st.Containers)
		if len(st.Containers) == 0 {
			if inCompose {
				st.State = "down"
			} else {
				st.State = "not_found"
			}
		} else {
			st.State = computeStackState(running, len(st.Containers))
		}
		stacks = append(stacks, st)
	}

	containers := make([]DockerStatusContainer, 0, len(id.Capabilities.Docker.AllowedContainers))
	for _, want := range id.Capabilities.Docker.AllowedContainers {
		var found *rawDockerPSRow
		for i := range rows {
			if slices.Contains(splitContainerNames(rows[i].Names), want) {
				found = &rows[i]
				break
			}
		}
		if found == nil {
			containers = append(containers, DockerStatusContainer{
				Name:   want,
				State:  "not_found",
				Status: "Container not found in Docker",
			})
			continue
		}
		containers = append(containers, DockerStatusContainer{
			ID:     found.ID,
			Name:   want,
			Image:  found.Image,
			State:  strings.ToLower(strings.TrimSpace(found.State)),
			Status: found.Status,
			Stack:  canonicalStackForContainer(found.Project, found.WorkingDir, composeDir),
		})
	}

	return DockerStatusReport{
		Stacks:     stacks,
		Containers: containers,
	}
}

func writeDockerStatusText(w interface{ Write([]byte) (int, error) }, report DockerStatusReport) {
	if len(report.Stacks) == 0 && len(report.Containers) == 0 {
		fmt.Fprintln(w, "No allowed Docker stacks or containers configured.")
		return
	}
	if len(report.Stacks) > 0 {
		fmt.Fprintln(w, "Docker Stacks:")
		for _, st := range report.Stacks {
			label := st.Name
			if st.DisplayName != "" && st.DisplayName != st.Name {
				label = fmt.Sprintf("%s (%s)", st.DisplayName, st.Name)
			}
			switch st.State {
			case "down":
				fmt.Fprintf(w, "  - %s [down] (0/0 containers; stack defined in compose.manager)\n", label)
			case "not_found":
				fmt.Fprintf(w, "  - %s [not_found] (not found in Docker or compose.manager)\n", label)
			default:
				fmt.Fprintf(w, "  - %s [%s] (%d/%d running)\n", label, st.State, st.RunningCount, st.ContainerCount)
				for _, c := range st.Containers {
					fmt.Fprintf(w, "      * %s: %s (%s)\n", c.Name, c.State, c.Status)
				}
			}
		}
	}
	if len(report.Containers) > 0 {
		fmt.Fprintln(w, "Docker Containers:")
		for _, c := range report.Containers {
			if c.Stack != "" {
				fmt.Fprintf(w, "  - %s [%s]: %s (%s)\n", c.Name, c.Stack, c.State, c.Status)
			} else {
				fmt.Fprintf(w, "  - %s: %s (%s)\n", c.Name, c.State, c.Status)
			}
		}
	}
}
