package main

// The chart's worker catalog (deploy/helm/platform/templates/worker-temporal.yaml $catalog) must
// equal what this binary registers. Rule for later branches: a branch that adds a worker plugin
// adds its catalog line in the same PR; TestChartCatalogMatchesRegistry fails otherwise.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/shared/kernel"

	"gopkg.in/yaml.v3"
)

const (
	chartDir       = "../../deploy/helm/platform"
	workerTemplate = chartDir + "/templates/worker-temporal.yaml"
	testImage      = "registry.example.invalid/worker-temporal@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// catalogAnnotation is the rendered catalog (JSON name -> pack) on the worker Deployment.
	catalogAnnotation = "platform.agentguard.pingalert.io/workflow-catalog"
)

// temporalTopologies are the canonical topologies that run a Temporal worker (airgap is off).
var temporalTopologies = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}

type manifest = map[string]interface{}

func helmTemplate(t *testing.T, values string, set ...string) ([]manifest, string, error) {
	t.Helper()
	return helmTemplateChart(t, chartDir, values, set...)
}

func helmTemplateChart(t *testing.T, chart, values string, set ...string) ([]manifest, string, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatalf("helm is required: %v", err)
	}
	args := append([]string{"template", "platform", chart, "--namespace", "platform", "-f", filepath.Join(chart, "values-"+values+".yaml")}, set...)
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("helm", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, stderr.String(), fmt.Errorf("%v: %s", err, stderr.String())
	}
	var docs []manifest
	dec := yaml.NewDecoder(&stdout)
	for {
		var m manifest
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		if m != nil {
			docs = append(docs, m)
		}
	}
	return docs, "", nil
}

func find(docs []manifest, kind, name string) manifest {
	for _, d := range docs {
		if d["kind"] == kind && dig(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

func dig(m interface{}, path ...string) interface{} {
	cur := m
	for _, p := range path {
		mm, ok := cur.(manifest)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func containerEnv(d manifest) map[string]interface{} {
	out := map[string]interface{}{}
	containers, _ := dig(d, "spec", "template", "spec", "containers").([]interface{})
	if len(containers) == 0 {
		return out
	}
	envs, _ := containers[0].(manifest)["env"].([]interface{})
	for _, e := range envs {
		em := e.(manifest)
		if v, ok := em["value"]; ok {
			out[em["name"].(string)] = v
		} else {
			out[em["name"].(string)] = em["valueFrom"]
		}
	}
	return out
}

// registryCatalog is name -> pack for every workflow reg registers.
func registryCatalog(t *testing.T, reg *exectemporal.Registry) map[string]string {
	t.Helper()
	all := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled}
	for _, p := range []kernel.PackID{hybridretention.Pack, "agp.identity"} {
		all[p] = kernel.PackEnabled
	}
	plan, err := reg.Entitled(all, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range plan {
		out[d.Name] = string(d.Pack)
	}
	if len(out) != len(reg.Names()) {
		t.Fatalf("registry %v has workflows outside the known packs", reg.Names())
	}
	return out
}

func catalogLines(t *testing.T, variable string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(workerTemplate)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`set \$` + variable + ` "([^"]+)" "([^"]+)"`)
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		if _, dup := out[m[1]]; dup {
			t.Fatalf("$%s line for %s appears twice", variable, m[1])
		}
		out[m[1]] = m[2]
	}
	return out
}

// TestChartCatalogMatchesRegistry: the chart's catalog equals, name for name and pack for pack,
// what registry(c) registers for an all-plugins configuration, both as written in the template
// and as rendered; the chart has no fixture catalog and no eval queues; a requested
// workflow the worker does not register (the data plane's included) fails the render.
func TestChartCatalogMatchesRegistry(t *testing.T) {
	c, deps := allPluginDeps()
	withDeprovision(&c, deps)
	reg, err := registry(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	production := registryCatalog(t, reg)
	if got := catalogLines(t, "production"); !reflect.DeepEqual(got, production) {
		t.Fatalf("chart $production %v, worker registry %v", got, production)
	}
	raw, err := os.ReadFile(workerTemplate)
	if err != nil {
		t.Fatal(err)
	}
	if got := catalogLines(t, "catalog"); len(got) != 0 {
		t.Fatalf("chart fixture $catalog lines %v, want none", got)
	}
	for _, gone := range []string{"eval-parent", "eval-child", "TEMPORAL_FIXTURES", "TEMPORAL_EVAL", "evalWorker", "WORKER_QUALIFICATION_ATTESTATION_"} {
		if strings.Contains(string(raw), gone) {
			t.Fatalf("the worker template still renders %s", gone)
		}
	}

	// Rendered: every production workflow requested on ci renders exactly the registry's
	// catalog and polls when entitled.: HITL is registered by the binary but
	// refused by the chart (TestChartGovernanceCatalog/hitl_refused), so the rendered comparison
	// requests maker-checker only.
	all := []string{hybridretention.WorkflowName, sodwf.WorkflowName, deprovisionwf.CascadeWorkflowName, deprovisionwf.SweeperWorkflowName}
	c, deps = allPluginDeps()
	withDeprovision(&c, deps)
	c.plugins.hitl = false
	reg, err = registry(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	docs, _, err := helmTemplate(t, "ci", "--set", "temporal.enabled=true", "--set-string", "temporal.worker.image="+testImage,
		"--set", "temporal.worker.workflows={"+strings.Join(all, ",")+"}", "--set", "temporal.entitledPacks={agp.hybrid,agp.identity}")
	if err != nil {
		t.Fatal(err)
	}
	d := find(docs, "Deployment", "worker-temporal")
	var rendered map[string]string
	if err := json.Unmarshal([]byte(fmt.Sprint(dig(d, "metadata", "annotations", catalogAnnotation))), &rendered); err != nil {
		t.Fatalf("rendered catalog annotation: %v", err)
	}
	if want := registryCatalog(t, reg); !reflect.DeepEqual(rendered, want) {
		t.Fatalf("rendered catalog %v, registry %v", rendered, want)
	}
	if dig(d, "spec", "replicas") != 1 || containerEnv(d)["TEMPORAL_WORKFLOWS"] != strings.Join(all, ",") {
		t.Fatalf("replicas %v env %v", dig(d, "spec", "replicas"), containerEnv(d))
	}
	// Not requested: no production plugin is in the catalog and none needs configuration.
	docs, _, err = helmTemplate(t, "ci", "--set", "temporal.enabled=true", "--set-string", "temporal.worker.image="+testImage, "--set", "temporal.entitledPacks={agp.hybrid}")
	if err != nil {
		t.Fatal(err)
	}
	d = find(docs, "Deployment", "worker-temporal")
	if got := fmt.Sprint(dig(d, "metadata", "annotations", catalogAnnotation)); got != `{}` || dig(d, "spec", "replicas") != 0 {
		t.Fatalf("unrequested catalog %s replicas %v", got, dig(d, "spec", "replicas"))
	}
	if _, ok := containerEnv(d)["WORKER_DATABASE_URL_FILE"]; ok {
		t.Fatal("database configured although no production plugin is requested")
	}
	// A requested workflow the worker does not register fails the render.
	for _, name := range []string{"agp.hybrid.Nope", "dep.core.PublishDatasetWorkflow", "dep.studio.ReviewWorkflow", "dep.studio.ReviewWorkflowFake",
		"dep.promotion.QualificationExpiryWorkflow", "eval.EvalParent"} {
		args := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage, "--set", "temporal.worker.workflows={" + name + "}"}
		if _, stderr, err := helmTemplate(t, "ci", args...); err == nil || !strings.Contains(stderr, "is not registered by the worker") {
			t.Fatalf("chart accepted unregistered %s: %v", name, err)
		}
	}
}

// withDeprovision adds the deprovision cascade plugin to an all-plugins configuration.
func withDeprovision(c *config, d *pluginDeps) {
	c.plugins.deprovisionCascade, c.plugins.deprovisionSweep = true, true
	d.deprovisionActs = fakeCascadeActivities{state: deprovisionwf.StateCompleted}
}

// TestChartDeprovisionWorker: with both deprovision workflows and agp.identity
// the worker gets the database and, outside local, the dedicated evidence key and keyring from
// their operator Secrets, mounted read-only and named by the two variables; never the verdict
// signing Secret. In local neither is mounted. One workflow alone fails the render.
func TestChartDeprovisionWorker(t *testing.T) {
	both := "temporal.worker.workflows={" + deprovisionwf.CascadeWorkflowName + "," + deprovisionwf.SweeperWorkflowName + "}"
	args := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
		"--set", "temporal.entitledPacks={agp.identity}", "--set", both}
	docs, _, err := helmTemplate(t, "ci", args...)
	if err != nil {
		t.Fatal(err)
	}
	d := find(docs, "Deployment", "worker-temporal")
	env := containerEnv(d)
	for name, want := range map[string]string{
		"WORKER_DATABASE_URL_FILE":                 "/var/run/secrets/worker-db/database-url",
		"WORKER_DEPROVISION_EVIDENCE_KEY_FILE":     "/var/run/secrets/worker-deprovision-evidence/seed",
		"WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE": "/var/run/secrets/worker-deprovision-evidence-keyring/keyring.json",
	} {
		if env[name] != want {
			t.Fatalf("ci env %s = %v, want %s", name, env[name], want)
		}
	}
	if dig(d, "spec", "replicas") != 1 {
		t.Fatalf("replicas %v", dig(d, "spec", "replicas"))
	}
	sources := strings.Join(secretSources(d), " ")
	for _, want := range []string{"volume:worker-deprovision-evidence=deprovision-evidence-key[seed>seed]",
		"volume:worker-deprovision-evidence-keyring=deprovision-evidence-keyring[keyring.json>keyring.json]"} {
		if !strings.Contains(sources, want) {
			t.Fatalf("secret sources %s lack %s", sources, want)
		}
	}
	if strings.Contains(sources, "verdict") {
		t.Fatalf("the worker mounts the verdict signing Secret: %s", sources)
	}
	mounts := podMounts(d)
	for name, path := range map[string]string{"worker-deprovision-evidence": "/var/run/secrets/worker-deprovision-evidence",
		"worker-deprovision-evidence-keyring": "/var/run/secrets/worker-deprovision-evidence-keyring"} {
		if m := mounts[name]; m == nil || m["mountPath"] != path || m["readOnly"] != true {
			t.Fatalf("mount %s = %v", name, m)
		}
	}
	docs, _, err = helmTemplate(t, "local", args...)
	if err != nil {
		t.Fatal(err)
	}
	d = find(docs, "Deployment", "worker-temporal")
	env = containerEnv(d)
	if _, ok := env["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"]; ok {
		t.Fatal("local renders the evidence key")
	}
	if _, ok := env["WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"]; ok {
		t.Fatal("local renders the evidence keyring")
	}
	if _, ok := env["WORKER_DATABASE_URL_FILE"]; !ok {
		t.Fatal("local deprovision worker has no database")
	}
	if strings.Contains(strings.Join(secretSources(d), " "), "deprovision-evidence") {
		t.Fatalf("local mounts an evidence Secret: %v", secretSources(d))
	}
	for _, alone := range []string{deprovisionwf.CascadeWorkflowName, deprovisionwf.SweeperWorkflowName} {
		one := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
			"--set", "temporal.entitledPacks={agp.identity}", "--set", "temporal.worker.workflows={" + alone + "}"}
		if _, stderr, err := helmTemplate(t, "ci", one...); err == nil || !strings.Contains(stderr, "must be requested together") {
			t.Fatalf("chart rendered %s alone: %v", alone, err)
		}
	}
}

// TestChartWorkerServiceAccount: the worker-temporal ServiceAccount exists (no token
// automount), the main worker Deployment runs as it, and no other worker Deployment renders (the
// eval workers left with the data plane).
func TestChartWorkerServiceAccount(t *testing.T) {
	docs, _, err := helmTemplate(t, "ci", "--set", "temporal.enabled=true", "--set-string", "temporal.worker.image="+testImage)
	if err != nil {
		t.Fatal(err)
	}
	sa := find(docs, "ServiceAccount", "worker-temporal")
	if sa == nil || sa["automountServiceAccountToken"] != false {
		t.Fatalf("ServiceAccount worker-temporal %v", sa)
	}
	main := find(docs, "Deployment", "worker-temporal")
	if dig(main, "spec", "template", "spec", "serviceAccountName") != "worker-temporal" || dig(main, "spec", "template", "spec", "automountServiceAccountToken") != false {
		t.Fatalf("main worker pod spec %v", dig(main, "spec", "template", "spec"))
	}
	evals := 0
	for _, d := range docs {
		name := fmt.Sprint(dig(d, "metadata", "name"))
		if d["kind"] == "Deployment" && strings.HasPrefix(name, "worker-temporal-") {
			evals++
			if v, ok := dig(d, "spec", "template", "spec").(manifest)["serviceAccountName"]; ok {
				t.Fatalf("eval worker %s sets serviceAccountName %v", name, v)
			}
		}
		if d["kind"] == "ServiceAccount" && name != "worker-temporal" && strings.HasPrefix(name, "worker-temporal") {
			t.Fatalf("unexpected worker ServiceAccount %s", name)
		}
	}
	if evals != 0 {
		t.Fatalf("eval worker Deployments = %d, want 0", evals)
	}
	if bootstrap := find(docs, "Job", "temporal-bootstrap"); dig(bootstrap, "spec", "template", "spec", "serviceAccountName") != nil {
		t.Fatal("bootstrap Job must keep its identity")
	}
	// temporal off: no ServiceAccount.
	docs, _, err = helmTemplate(t, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if find(docs, "ServiceAccount", "worker-temporal") != nil {
		t.Fatal("ServiceAccount rendered with exec.temporal off")
	}
}

// govChart is a temporary copy of the chart whose values-fragments/kill.yaml has edit applied to
// its kill map (the render-test precedent: the fragment is not a values key).
func govChart(t *testing.T, edit func(kill map[string]interface{})) string {
	t.Helper()
	chart := filepath.Join(t.TempDir(), "platform")
	if err := os.CopyFS(chart, os.DirFS(chartDir)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(chart, "values-fragments", "kill.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	k := doc["kill"].(map[string]interface{})
	edit(k)
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return chart
}

// killOn is a complete kill executor fragment.
func killOn(k map[string]interface{}) {
	k["enabled"] = true
	k["ttlSeconds"] = 30
	k["signingKeySecretName"] = "kill-signing-key"
	k["signing"].(map[string]interface{})["keyId"] = "kill-key-1"
	k["signing"].(map[string]interface{})["publicKeySecretName"] = "kill-public-key"
}

func podVolumes(d manifest) map[string]manifest {
	out := map[string]manifest{}
	vols, _ := dig(d, "spec", "template", "spec", "volumes").([]interface{})
	for _, v := range vols {
		out[v.(manifest)["name"].(string)] = v.(manifest)
	}
	return out
}

func podMounts(d manifest) map[string]manifest {
	out := map[string]manifest{}
	containers, _ := dig(d, "spec", "template", "spec", "containers").([]interface{})
	mounts, _ := containers[0].(manifest)["volumeMounts"].([]interface{})
	for _, m := range mounts {
		out[m.(manifest)["name"].(string)] = m.(manifest)
	}
	return out
}

// egressPorts are the worker NetworkPolicy's egress ports.
func egressPorts(docs []manifest) map[int]bool {
	out := map[int]bool{}
	np := find(docs, "NetworkPolicy", "worker-temporal")
	rules, _ := dig(np, "spec", "egress").([]interface{})
	for _, r := range rules {
		ports, _ := r.(manifest)["ports"].([]interface{})
		for _, p := range ports {
			if n, ok := p.(manifest)["port"].(int); ok {
				out[n] = true
			}
		}
	}
	return out
}

// egressPeers are the `to` peers of the worker NetworkPolicy's egress rules that open port.
func egressPeers(docs []manifest, port int) string {
	var out []string
	np := find(docs, "NetworkPolicy", "worker-temporal")
	rules, _ := dig(np, "spec", "egress").([]interface{})
	for _, r := range rules {
		ports, _ := r.(manifest)["ports"].([]interface{})
		for _, p := range ports {
			if n, ok := p.(manifest)["port"].(int); ok && n == port {
				out = append(out, fmt.Sprint(r.(manifest)["to"]))
			}
		}
	}
	return strings.Join(out, " ")
}

// secretSources are the worker Deployment's Secret-sourced env (name=secret/key) and Secret
// volumes (secret: items).
func secretSources(d manifest) []string {
	var out []string
	for name, v := range containerEnv(d) {
		if ref := dig(v, "secretKeyRef"); ref != nil {
			out = append(out, "env:"+name+"="+fmt.Sprint(dig(ref, "name"))+"/"+fmt.Sprint(dig(ref, "key")))
		}
	}
	for name, v := range podVolumes(d) {
		if sec, ok := v["secret"].(manifest); ok {
			var items []string
			list, _ := sec["items"].([]interface{})
			for _, it := range list {
				items = append(items, fmt.Sprint(it.(manifest)["key"])+">"+fmt.Sprint(it.(manifest)["path"]))
			}
			out = append(out, "volume:"+name+"="+fmt.Sprint(sec["secretName"])+"["+strings.Join(items, ",")+"]")
		}
	}
	sort.Strings(out)
	return out
}

// governanceEnv are the env names only the governance plugins render.
var governanceEnv = regexp.MustCompile(`^(WORKER_HITL_|WORKER_VALKEY_|WORKER_KILL_|WORKER_QUALIFICATION_|WORKER_MAKER_CHECKER_)`)

// TestChartGovernanceCatalog (F1, F17, F18, F24, F25): the maker-checker
// worker renders its database, cap file and kill executor settings exactly when their switches
// are on; HITL is refused by the chart; unrequested, the worker Deployment and NetworkPolicy do
// not change whatever the kill settings are.
func TestChartGovernanceCatalog(t *testing.T) {
	base := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
		"--set", "temporal.entitledPacks={agp.identity,agp.hybrid}"}
	sodOnly := append(append([]string{}, base...), "--set", "temporal.worker.workflows={"+sodwf.WorkflowName+"}")
	killChart := govChart(t, killOn)
	render := func(t *testing.T, chart string, set ...string) ([]manifest, manifest) {
		t.Helper()
		docs, _, err := helmTemplateChart(t, chart, "ci", set...)
		if err != nil {
			t.Fatal(err)
		}
		d := find(docs, "Deployment", "worker-temporal")
		if d == nil {
			t.Fatal("no worker-temporal Deployment")
		}
		return docs, d
	}

	t.Run("not_requested", func(t *testing.T) {
		for _, workflows := range []string{"", hybridretention.WorkflowName} {
			set := append([]string{}, base...)
			if workflows != "" {
				set = append(set, "--set", "temporal.worker.workflows={"+workflows+"}")
			}
			plainDocs, plain := render(t, chartDir, set...)
			wideDocs, wide := render(t, killChart, set...)
			if !reflect.DeepEqual(plain, wide) || !reflect.DeepEqual(find(plainDocs, "NetworkPolicy", "worker-temporal"), find(wideDocs, "NetworkPolicy", "worker-temporal")) {
				t.Fatalf("workflows %q: the unrequested worker changed with the kill settings", workflows)
			}
			for name := range containerEnv(wide) {
				if governanceEnv.MatchString(name) {
					t.Fatalf("workflows %q: governance env %s rendered", workflows, name)
				}
			}
			for name := range podVolumes(wide) {
				if strings.Contains(name, "kill") || strings.Contains(name, "valkey") || strings.Contains(name, "attestation") || name == "maker-checker" {
					t.Fatalf("workflows %q: governance volume %s rendered", workflows, name)
				}
			}
			if egressPorts(wideDocs)[6379] {
				t.Fatalf("workflows %q: Valkey egress rendered", workflows)
			}
		}
	})

	t.Run("sod_bare", func(t *testing.T) {
		docs, d := render(t, chartDir, sodOnly...)
		if got := fmt.Sprint(dig(d, "metadata", "annotations", catalogAnnotation)); got != `{"agp.identity.MakerCheckerWorkflow":"agp.identity"}` || dig(d, "spec", "replicas") != 1 {
			t.Fatalf("catalog %s replicas %v", got, dig(d, "spec", "replicas"))
		}
		env := containerEnv(d)
		if env["WORKER_DATABASE_URL_FILE"] != "/var/run/secrets/worker-db/database-url" || env["WORKER_MAKER_CHECKER_FILE"] != "/etc/platform/p4-values/maker-checker.yaml" ||
			env["TEMPORAL_WORKFLOWS"] != sodwf.WorkflowName {
			t.Fatalf("env %v", env)
		}
		for name := range env {
			if governanceEnv.MatchString(name) && name != "WORKER_MAKER_CHECKER_FILE" {
				t.Fatalf("bare maker-checker rendered %s", name)
			}
		}
		cap := podVolumes(d)["maker-checker"]
		if dig(cap, "configMap", "name") != "platform-p4-values" || fmt.Sprint(dig(cap, "configMap", "items")) != "[map[key:maker-checker.yaml path:maker-checker.yaml]]" ||
			podMounts(d)["maker-checker"]["mountPath"] != "/etc/platform/p4-values" || podMounts(d)["maker-checker"]["readOnly"] != true {
			t.Fatalf("cap volume %v mount %v", cap, podMounts(d)["maker-checker"])
		}
		if ports := egressPorts(docs); !ports[5432] || ports[6379] {
			t.Fatalf("egress ports %v", ports)
		}
	})

	t.Run("sod_kill", func(t *testing.T) {
		docs, d := render(t, killChart, sodOnly...)
		env := containerEnv(d)
		want := map[string]interface{}{
			"WORKER_KILL_SIGNING_KEY_FILE": "/var/run/secrets/worker-kill-signing/private-key.pem", "WORKER_KILL_KEY_ID": "kill-key-1",
			"WORKER_KILL_TTL_SECONDS": "30", "WORKER_KILL_FALLBACK_DIR": "/var/lib/worker-temporal/kill-fallback",
			"WORKER_VALKEY_ADDR": "valkey:6379", "WORKER_VALKEY_PASSWORD_FILE": "/var/run/secrets/worker-valkey/password",
		}
		for k, v := range want {
			if env[k] != v {
				t.Fatalf("%s = %v, want %v (env %v)", k, env[k], v, env)
			}
		}
		vols, mounts := podVolumes(d), podMounts(d)
		if dig(vols["worker-kill-signing"], "secret", "secretName") != "kill-signing-key" ||
			fmt.Sprint(dig(vols["worker-kill-signing"], "secret", "items")) != "[map[key:private-key.pem path:private-key.pem]]" ||
			dig(vols["worker-valkey"], "secret", "secretName") != "valkey-credentials" ||
			fmt.Sprint(dig(vols["worker-valkey"], "secret", "items")) != "[map[key:password path:password]]" ||
			fmt.Sprint(dig(vols["kill-fallback"], "emptyDir", "sizeLimit")) != "16Mi" {
			t.Fatalf("kill volumes %v", vols)
		}
		for name, path := range map[string]string{"worker-kill-signing": "/var/run/secrets/worker-kill-signing", "worker-valkey": "/var/run/secrets/worker-valkey",
			"kill-fallback": "/var/lib/worker-temporal/kill-fallback"} {
			if mounts[name]["mountPath"] != path || (name != "kill-fallback" && mounts[name]["readOnly"] != true) {
				t.Fatalf("mount %s %v", name, mounts[name])
			}
		}
		containers := dig(d, "spec", "template", "spec", "containers").([]interface{})
		if dig(containers[0], "securityContext", "readOnlyRootFilesystem") != true {
			t.Fatal("readOnlyRootFilesystem dropped")
		}
		if ports := egressPorts(docs); !ports[6379] || !ports[5432] {
			t.Fatalf("egress ports %v", ports)
		}
		// In-chart Valkey: the 6379 rule admits only the Valkey pods.
		if got := egressPeers(docs, 6379); got != "[map[podSelector:map[matchLabels:map[app:valkey]]]]" {
			t.Fatalf("Valkey egress peers %s", got)
		}
		// External Valkey (staging): the address follows valkey.externalHost, egress to any peer on 6379.
		docs, _, err := helmTemplateChart(t, killChart, "staging", append(append([]string{}, sodOnly...), "--set", "temporal.server.enabled=false",
			"--set", "temporal.external.host=temporal-frontend.temporal.svc.cluster.local", "--set-string", "valkey.externalHost=cache.example.invalid")...)
		if err != nil {
			t.Fatal(err)
		}
		if got := containerEnv(find(docs, "Deployment", "worker-temporal"))["WORKER_VALKEY_ADDR"]; got != "cache.example.invalid:6379" || !egressPorts(docs)[6379] {
			t.Fatalf("external Valkey address %v egress %v", got, egressPorts(docs))
		}
		if got := egressPeers(docs, 6379); got != "[map[ipBlock:map[cidr:0.0.0.0/0]] map[namespaceSelector:map[]]]" {
			t.Fatalf("external Valkey egress peers %s (want platform.anyPeer)", got)
		}
		// valkey.externalPort moves the address and the egress rule to that port.
		docs, _, err = helmTemplateChart(t, killChart, "staging", append(append([]string{}, sodOnly...), "--set", "temporal.server.enabled=false",
			"--set", "temporal.external.host=temporal-frontend.temporal.svc.cluster.local", "--set-string", "valkey.externalHost=cache.example.invalid",
			"--set", "valkey.externalPort=6380")...)
		if err != nil {
			t.Fatal(err)
		}
		if got := containerEnv(find(docs, "Deployment", "worker-temporal"))["WORKER_VALKEY_ADDR"]; got != "cache.example.invalid:6380" || !egressPorts(docs)[6380] || egressPorts(docs)[6379] {
			t.Fatalf("external Valkey port address %v egress %v", got, egressPorts(docs))
		}
	})

	t.Run("kill_refusals", func(t *testing.T) {
		for name, tc := range map[string]struct {
			edit func(map[string]interface{})
			set  []string
			want string
		}{
			"secret_name_empty":   {func(k map[string]interface{}) { killOn(k); k["signingKeySecretName"] = "" }, nil, "kill.signingKeySecretName"},
			"secret_name_missing": {func(k map[string]interface{}) { killOn(k); delete(k, "signingKeySecretName") }, nil, "kill.signingKeySecretName"},
			"secret_name_invalid": {func(k map[string]interface{}) { killOn(k); k["signingKeySecretName"] = "Kill_Key" }, nil, "kill.signingKeySecretName"},
			"key_id_bad":          {func(k map[string]interface{}) { killOn(k); k["signing"].(map[string]interface{})["keyId"] = "kill key" }, nil, "kill.signing.keyId"},
			"key_id_empty":        {func(k map[string]interface{}) { killOn(k); k["signing"].(map[string]interface{})["keyId"] = "" }, nil, "kill.signing.keyId"},
			"ttl_0":               {func(k map[string]interface{}) { killOn(k); k["ttlSeconds"] = 0 }, nil, "kill.ttlSeconds"},
			"ttl_31":              {func(k map[string]interface{}) { killOn(k); k["ttlSeconds"] = 31 }, nil, "kill.ttlSeconds"},
			"valkey_secret_empty": {killOn, []string{"--set-string", "valkey.secretName="}, "secretName"},
		} {
			t.Run(name, func(t *testing.T) {
				chart := govChart(t, tc.edit)
				_, stderr, err := helmTemplateChart(t, chart, "ci", append(append([]string{}, sodOnly...), tc.set...)...)
				if err == nil || !strings.Contains(stderr, tc.want) {
					t.Fatalf("render accepted (%v) or did not name %s: %s", err, tc.want, stderr)
				}
				if !strings.HasPrefix(name, "ttl_") {
					return
				}
				// templates/kill-fallback.yaml refuses the same TTL first; without it
				// the worker template's own refusal must still stop the render.
				if err := os.Remove(filepath.Join(chart, "templates", "kill-fallback.yaml")); err != nil {
					t.Fatal(err)
				}
				_, stderr, err = helmTemplateChart(t, chart, "ci", append(append([]string{}, sodOnly...), tc.set...)...)
				if want := "kill.ttlSeconds (values-fragments/kill.yaml) must be within 1..30 for the worker's kill publisher"; err == nil || !strings.Contains(stderr, want) {
					t.Fatalf("worker template accepted the TTL (%v) or did not name it: %s", err, stderr)
				}
			})
		}
		// The kill settings are refused only for a maker-checker worker: a bad fragment with the
		// workflow unrequested still renders the worker. (: control-api, the publisher,
		// now refuses the same fragment in its own template, so only the worker's refusal is checked.)
		chart := govChart(t, func(k map[string]interface{}) { killOn(k); k["signingKeySecretName"] = "" })
		if _, stderr, err := helmTemplateChart(t, chart, "ci", base...); err != nil && strings.Contains(stderr, "templates/worker-temporal.yaml") {
			t.Fatalf("unrequested worker refused on kill settings: %s", stderr)
		}
	})

	t.Run("hitl_refused", func(t *testing.T) {
		for _, workflows := range []string{hitlwf.WorkflowName, hitlwf.WorkflowName + "," + sodwf.WorkflowName} {
			_, stderr, err := helmTemplate(t, "ci", append(append([]string{}, base...), "--set", "temporal.worker.workflows={"+workflows+"}")...)
			if err == nil || !strings.Contains(stderr, "temporal.worker.workflows: agp.identity.HITLApprovalWorkflow is not deployable from the chart (no worker agent SVID for tool-gw; docs/operator/worker-governance-workflows.md)") {
				t.Fatalf("HITL rendered (%s): %v %s", workflows, err, stderr)
			}
		}
	})

	t.Run("credential_allowlist", func(t *testing.T) {
		db := "volume:worker-db=worker-temporal-db[database-url>database-url]"
		for name, tc := range map[string]struct {
			chart string
			set   []string
			want  []string
		}{
			"sod_bare": {chartDir, sodOnly, []string{db}},
			"sod_kill": {killChart, sodOnly, []string{db, "volume:worker-kill-signing=kill-signing-key[private-key.pem>private-key.pem]",
				"volume:worker-valkey=valkey-credentials[password>password]"}},
		} {
			_, d := render(t, tc.chart, tc.set...)
			want := append([]string{}, tc.want...)
			sort.Strings(want)
			if got := secretSources(d); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: Secret sources %v, want %v", name, got, want)
			}
		}
	})
}

// TestChartDeprovisionWorkerKill: with kill.enabled, a worker running the deprovision
// workflows (no maker-checker) gets the kill settings, the signing key mount, the fallback volume
// and Valkey, exactly as the kill recovery executor gets them; without kill.enabled none of them.
func TestChartDeprovisionWorkerKill(t *testing.T) {
	set := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
		"--set", "temporal.entitledPacks={agp.identity}",
		"--set", "temporal.worker.workflows={" + deprovisionwf.CascadeWorkflowName + "," + deprovisionwf.SweeperWorkflowName + "}"}
	docs, _, err := helmTemplateChart(t, govChart(t, killOn), "ci", set...)
	if err != nil {
		t.Fatal(err)
	}
	d := find(docs, "Deployment", "worker-temporal")
	env := containerEnv(d)
	for k, v := range map[string]interface{}{
		"WORKER_KILL_SIGNING_KEY_FILE": "/var/run/secrets/worker-kill-signing/private-key.pem", "WORKER_KILL_KEY_ID": "kill-key-1",
		"WORKER_KILL_TTL_SECONDS": "30", "WORKER_KILL_FALLBACK_DIR": "/var/lib/worker-temporal/kill-fallback",
		"WORKER_VALKEY_ADDR": "valkey:6379", "WORKER_VALKEY_PASSWORD_FILE": "/var/run/secrets/worker-valkey/password",
		"WORKER_DEPROVISION_EVIDENCE_KEY_FILE": "/var/run/secrets/worker-deprovision-evidence/seed",
	} {
		if env[k] != v {
			t.Fatalf("%s = %v, want %v (env %v)", k, env[k], v, env)
		}
	}
	if _, ok := env["WORKER_MAKER_CHECKER_FILE"]; ok {
		t.Fatal("a deprovision-only worker renders the maker-checker settings")
	}
	vols, mounts := podVolumes(d), podMounts(d)
	if dig(vols["worker-kill-signing"], "secret", "secretName") != "kill-signing-key" ||
		fmt.Sprint(dig(vols["worker-kill-signing"], "secret", "items")) != "[map[key:private-key.pem path:private-key.pem]]" ||
		dig(vols["worker-valkey"], "secret", "secretName") != "valkey-credentials" ||
		fmt.Sprint(dig(vols["kill-fallback"], "emptyDir", "sizeLimit")) != "16Mi" {
		t.Fatalf("kill volumes %v", vols)
	}
	for name, path := range map[string]string{"worker-kill-signing": "/var/run/secrets/worker-kill-signing", "worker-valkey": "/var/run/secrets/worker-valkey",
		"kill-fallback": "/var/lib/worker-temporal/kill-fallback"} {
		if mounts[name]["mountPath"] != path || (name != "kill-fallback" && mounts[name]["readOnly"] != true) {
			t.Fatalf("mount %s %v", name, mounts[name])
		}
	}
	if ports := egressPorts(docs); !ports[6379] || !ports[5432] {
		t.Fatalf("egress ports %v", ports)
	}
	// kill.enabled off (the shipped fragment): no kill settings, mounts or Valkey.
	docs, _, err = helmTemplate(t, "ci", set...)
	if err != nil {
		t.Fatal(err)
	}
	d = find(docs, "Deployment", "worker-temporal")
	for name := range containerEnv(d) {
		if strings.HasPrefix(name, "WORKER_KILL_") || strings.HasPrefix(name, "WORKER_VALKEY_") {
			t.Fatalf("kill off: %s rendered", name)
		}
	}
	for name := range podVolumes(d) {
		if strings.Contains(name, "kill") || strings.Contains(name, "valkey") {
			t.Fatalf("kill off: volume %s rendered", name)
		}
	}
	if egressPorts(docs)[6379] {
		t.Fatal("kill off: Valkey egress rendered")
	}
}
