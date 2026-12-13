package fixture_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const module = "../../scripts/fixtures/verify_minio_fixture.py"
const tagObject = "01ce918d8279a20e4706b96a64396146894adee4"
const commit = "07c3a429bfed433e49018cb0f78a52145d4bedeb"

func identity() map[string]any {
	return map[string]any{
		"source_origin": "https://github.com/minio/minio.git",
		"tag":           "RELEASE.2025-09-07T16-13-09Z",
		"tag_object":    tagObject, "source_commit": commit,
		"remote_refs": map[string]string{"tag": tagObject, "peeled": commit},
		"tag_api":     map[string]any{"sha": tagObject, "tag": "RELEASE.2025-09-07T16-13-09Z", "object": map[string]string{"sha": commit, "type": "commit"}, "verification": map[string]any{"verified": true}},
	}
}

func python(t *testing.T, expression string, args ...string) (string, error) {
	t.Helper()
	code := "import importlib.util,json,sys; s=importlib.util.spec_from_file_location('v',sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); " + expression
	cmd := exec.Command("python3", append([]string{"-c", code, module}, args...)...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func checkIdentity(t *testing.T, data map[string]any, want string) {
	t.Helper()
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	output, err := python(t, "m.check_identity(json.loads(sys.argv[2]))", string(encoded))
	if err == nil || !strings.Contains(output, "ValueError: ") || !strings.Contains(output, want) {
		t.Fatalf("wanted %s rejection, got %v: %s", want, err, output)
	}
}

func TestRejectsTagObject(t *testing.T) {
	data := identity()
	data["remote_refs"].(map[string]string)["tag"] = strings.Repeat("0", 40)
	checkIdentity(t, data, "tag object")
}
func TestRejectsCommit(t *testing.T) {
	data := identity()
	data["remote_refs"].(map[string]string)["peeled"] = strings.Repeat("0", 40)
	checkIdentity(t, data, "commit")
}
func TestRejectsUnverifiedTag(t *testing.T) {
	data := identity()
	data["tag_api"].(map[string]any)["verification"].(map[string]any)["verified"] = false
	checkIdentity(t, data, "verified")
}
func TestRejectsURLRewrite(t *testing.T) {
	data := identity()
	data["source_origin"] = "https://evil.invalid/minio.git"
	checkIdentity(t, data, "origin")
}
func TestRejectsAutoToolchain(t *testing.T) {
	output, err := python(t, "m.check_build_environment({'GOTOOLCHAIN':'auto','GOPROXY':'https://proxy.golang.org','GOSUMDB':'sum.golang.org','CGO_ENABLED':'0','SOURCE_DATE_EPOCH':'1757268130'})")
	if err == nil || !strings.Contains(output, "ValueError: GOTOOLCHAIN") {
		t.Fatalf("auto toolchain accepted: %v %s", err, output)
	}
}
func TestRejectsDirtyCheckout(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.name", "Fixture Test"}, {"config", "user.email", "test@example.invalid"}} {
		if output, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, output)
		}
	}
	file := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(file, []byte("module example.invalid/test\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "go.mod"}, {"commit", "-qm", "source"}} {
		if output, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, output)
		}
	}
	head, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("module example.invalid/changed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	output, err := python(t, "m.check_checkout(sys.argv[2],sys.argv[3])", dir, strings.TrimSpace(string(head)))
	if err == nil || !strings.Contains(output, "ValueError: dirty") {
		t.Fatalf("dirty checkout accepted: %v %s", err, output)
	}
}
func TestRejectsModifiedModules(t *testing.T) {
	output, err := python(t, "m.check_module_hashes({'go.mod':'abc','go.sum':'def'},{'go.mod':'changed','go.sum':'def'})")
	if err == nil || !strings.Contains(output, "ValueError: go.mod") {
		t.Fatalf("module drift accepted: %v %s", err, output)
	}
}
func TestRejectsMissingArchitecture(t *testing.T) {
	output, err := python(t, "m.platform_map([{'platform':'linux/amd64'}])")
	if err == nil || !strings.Contains(output, "ValueError: ") || !strings.Contains(output, "linux/arm64") {
		t.Fatalf("arm64 missing accepted: %v %s", err, output)
	}
}
func TestRejectsHealthOnly(t *testing.T) {
	result := map[string]any{"health_live": true, "signed_bucket_create": true, "signed_put": false, "signed_get": false, "byte_match": false}
	encoded, _ := json.Marshal(result)
	output, err := python(t, "m.check_smoke_result(json.loads(sys.argv[2]))", string(encoded))
	if err == nil || !strings.Contains(output, "ValueError: signed_put") {
		t.Fatalf("health-only accepted: %v %s", err, output)
	}
}

func TestRejectsMismatchedPayloadHashes(t *testing.T) {
	result := map[string]any{"health_live": true, "signed_bucket_create": true, "signed_put": true, "signed_get": true, "byte_match": true,
		"payload_sha256": "68a9815bc8ce0c2aee771055a504bcb02dc92dec36253886feab4000d32059a8", "download_sha256": strings.Repeat("b", 64)}
	encoded, _ := json.Marshal(result)
	output, err := python(t, "m.check_smoke_result(json.loads(sys.argv[2]))", string(encoded))
	if err == nil || !strings.Contains(output, "ValueError: S3 payload SHA-256 mismatch") {
		t.Fatalf("changed GET bytes accepted: %v %s", err, output)
	}
}
func TestRejectsMissingQA(t *testing.T) {
	output, err := python(t, "m.check_qa({'acceptance_decision':'pending_qa_review'})")
	if err == nil || !strings.Contains(output, "ValueError: qa-"+"agent acceptance required") {
		t.Fatalf("QA absent accepted: %v %s", err, output)
	}
}

func TestPinnedGoArchiveUsesPublisherFilename(t *testing.T) {
	output, err := python(t, "print(m.go_archive_name('darwin-arm64'))")
	if err != nil || strings.TrimSpace(output) != "go1.27.5.darwin-arm64.tar.gz" {
		t.Fatalf("publisher archive name changed: %v %s", err, output)
	}
}

func TestOCIRejectsChangedBinaryAndManifest(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "layout.tar")
	code := "data,index,platforms,blobs=m.package({'linux/amd64':b'AMD64','linux/arm64':b'ARM64'},b'GNU AFFERO license',1757268130); open(sys.argv[2],'wb').write(data); lock={'oci_index_sha256':index,'platforms':platforms}; m.verify_oci(sys.argv[2],lock); lock['platforms'][0]['binary_sha256']='b'*64; m.verify_oci(sys.argv[2],lock)"
	output, err := python(t, code, archive)
	if err == nil || !strings.Contains(output, "ValueError: binary hash changed") {
		t.Fatalf("changed binary hash accepted: %v %s", err, output)
	}
	code = "data,index,platforms,blobs=m.package({'linux/amd64':b'AMD64','linux/arm64':b'ARM64'},b'GNU AFFERO license',1757268130); open(sys.argv[2],'wb').write(data); lock={'oci_index_sha256':index,'platforms':platforms}; lock['platforms'][1]['oci_manifest_sha256']='b'*64; m.verify_oci(sys.argv[2],lock)"
	output, err = python(t, code, archive)
	if err == nil || !strings.Contains(output, "ValueError: OCI manifest") {
		t.Fatalf("changed manifest hash accepted: %v %s", err, output)
	}
}

func TestOCIRejectsChangedBlob(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "layout.tar")
	code := "data,index,platforms,blobs=m.package({'linux/amd64':b'AMD64','linux/arm64':b'ARM64'},b'GNU AFFERO license',1757268130); open(sys.argv[2],'wb').write(data); lock={'oci_index_sha256':index,'platforms':platforms}; m.verify_oci(sys.argv[2],lock); import tarfile; f=tarfile.open(sys.argv[2]); member=next(x for x in f if x.name.startswith('blobs/sha256/')); f.close(); data=bytearray(data); data[member.offset_data]+=1; open(sys.argv[2],'wb').write(data); m.verify_oci(sys.argv[2],lock)"
	output, err := python(t, code, archive)
	if err == nil || !strings.Contains(output, "ValueError: OCI blob hash changed") {
		t.Fatalf("changed OCI blob accepted: %v %s", err, output)
	}
}

func TestRejectsMissingSecondCanonicalArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "missing-rebuild.tar")
	output, err := python(t, "m.check_rebuild(sys.argv[2], '1'*64)", archive)
	if err == nil || !strings.Contains(output, "ValueError: second canonical OCI archive missing") {
		t.Fatalf("missing rebuild accepted: %v %s", err, output)
	}
}

func TestRejectsArchiveOutsideRepository(t *testing.T) {
	output, err := python(t, "m.archive_reference('/tmp/elsewhere.tar','/repo')")
	if err == nil || !strings.Contains(output, "ValueError: OCI archive outside repository") {
		t.Fatalf("external archive accepted: %v %s", err, output)
	}
}

func TestHealthWaitToleratesTransientDisconnect(t *testing.T) {
	code := "import http.client; calls=[0]; exec('def probe(url,timeout):\\n calls[0]+=1\\n if calls[0]==1: raise http.client.RemoteDisconnected(\"temporary\")\\n return type(\"Response\",(),{\"status\":200,\"__enter__\":lambda self:self,\"__exit__\":lambda self,*a:None})()'); m.local_http=probe; print(m.wait_health('http://127.0.0.1:9000/minio/health/live',attempts=2,interval=0))"
	output, err := python(t, code)
	if err != nil || strings.TrimSpace(output) != "True" {
		t.Fatalf("transient socket reset rejected: %v %s", err, output)
	}
}

func TestNormalBuildRejectsChangedApprovedLockWithoutRewriting(t *testing.T) {
	approved, err := os.ReadFile("../../deploy/fixtures/minio/source.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"oci_index_sha256", "oci_archive_sha256", "build_flags", "binary_sha256", "oci_manifest_sha256"} {
		t.Run(field, func(t *testing.T) {
			var actual map[string]any
			if err := json.Unmarshal(approved, &actual); err != nil {
				t.Fatal(err)
			}
			if field == "oci_archive_sha256" {
				actual[field] = "1a72349d2a264d887a843deea6ef5095ffb11ce51c09b4fc414ec3187ada78d5"
			}
			original, err := json.Marshal(actual)
			if err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(t.TempDir(), "source.lock")
			if err := os.WriteFile(lock, original, 0600); err != nil {
				t.Fatal(err)
			}
			switch field {
			case "build_flags":
				actual[field].(map[string]any)["GOTOOLCHAIN"] = "auto"
			case "binary_sha256", "oci_manifest_sha256":
				actual["platforms"].([]any)[0].(map[string]any)[field] = strings.Repeat("f", 64)
			default:
				actual[field] = strings.Repeat("f", 64)
			}
			generated, _ := json.Marshal(actual)
			output, err := python(t, "m.approve_lock(sys.argv[2],json.loads(sys.argv[3]),False)", lock, string(generated))
			if err == nil || !strings.Contains(output, "ValueError: approved lock mismatch") {
				t.Fatalf("%s drift accepted: %v %s", field, err, output)
			}
			after, err := os.ReadFile(lock)
			if err != nil || string(after) != string(original) {
				t.Fatalf("lock overwritten after rejection: %v", err)
			}
		})
	}
}

func TestNormalBuildNeverRepairsTamperedApprovedLock(t *testing.T) {
	data, err := os.ReadFile("../../deploy/fixtures/minio/source.lock")
	if err != nil {
		t.Fatal(err)
	}
	var generated map[string]any
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(t.TempDir(), "source.lock")
	var altered map[string]any
	if err := json.Unmarshal(data, &altered); err != nil {
		t.Fatal(err)
	}
	altered["platforms"].([]any)[1].(map[string]any)["oci_manifest_sha256"] = strings.Repeat("f", 64)
	tampered, _ := json.Marshal(altered)
	if err := os.WriteFile(lock, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(generated)
	output, err := python(t, "m.approve_lock(sys.argv[2],json.loads(sys.argv[3]),False)", lock, string(encoded))
	if err == nil || !strings.Contains(output, "ValueError: approved lock mismatch") {
		t.Fatalf("tampered approved lock repaired: %v %s", err, output)
	}
	after, err := os.ReadFile(lock)
	if err != nil || string(after) != string(tampered) {
		t.Fatalf("approved lock mutated: %v", err)
	}
}

func TestNormalBuildRequiresExistingLock(t *testing.T) {
	output, err := python(t, "m.approve_lock(sys.argv[2],{},False)", filepath.Join(t.TempDir(), "missing.lock"))
	if err == nil || !strings.Contains(output, "ValueError: approved lock missing") {
		t.Fatalf("missing approved lock accepted: %v %s", err, output)
	}
}

func TestHostedCIUsesCommittedLockInIsolatedRepository(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("init", "-q")
	lock := filepath.Join(root, "deploy", "fixtures", "minio", "source.lock")
	if err := os.MkdirAll(filepath.Dir(lock), 0755); err != nil {
		t.Fatal(err)
	}
	committed := []byte(`{"oci_index_sha256":"approved"}`)
	if err := os.WriteFile(lock, committed, 0644); err != nil {
		t.Fatal(err)
	}
	git("add", "deploy/fixtures/minio/source.lock")
	git("-c", "user.name=T03 Test", "-c", "user.email=t03@example.invalid", "commit", "-qm", "approved lock")
	check := func(path, want string) {
		t.Helper()
		code := "m.approve_lock(sys.argv[2],json.loads(m.Path(sys.argv[2]).read_text()),False,sys.argv[3])"
		output, err := python(t, code, path, root)
		if want == "" && err != nil {
			t.Fatalf("clean committed lock rejected: %v %s", err, output)
		}
		if want != "" && (err == nil || !strings.Contains(output, want)) {
			t.Fatalf("unapproved lock accepted: %v %s", err, output)
		}
	}
	check(lock, "")
	if err := os.WriteFile(lock, []byte(`{"oci_index_sha256":"changed"}`), 0644); err != nil {
		t.Fatal(err)
	}
	check(lock, "approved lock differs from committed CI lock")
	if err := os.WriteFile(lock, committed, 0644); err != nil {
		t.Fatal(err)
	}
	untracked := filepath.Join(root, "untracked.lock")
	if err := os.WriteFile(untracked, committed, 0644); err != nil {
		t.Fatal(err)
	}
	check(untracked, "approved lock is not committed in CI")
}

func TestHostedCIForbidsMaintenanceRefresh(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	output, err := python(t, "m.approve_lock('/tmp/missing.lock',{},True)")
	if err == nil || !strings.Contains(output, "ValueError: lock maintenance prohibited in CI") {
		t.Fatalf("CI maintenance refresh accepted: %v %s", err, output)
	}
}

// TestCINeverUploadsUnapprovedOCIBytes: no workflow of the tree names an OCI archive of the AGPL fixture, so hosted CI
// never uploads one. Every tree has a workflow to read.
func TestCINeverUploadsUnapprovedOCIBytes(t *testing.T) {
	workflows, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.y*ml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflow to read: %v", err)
	}
	for _, name := range workflows {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "oci-layout") {
			t.Fatalf("%s names an OCI archive of the AGPL fixture: hosted CI must never upload one", name)
		}
	}
}

// TestSmokeWrapperReadsTheBuildRecordNextToItsEvidence: scripts/test_minio_fixture.sh hands the verifier the build
// record beside --evidence, in both flag forms, lets an explicit --build win, and refuses to run without --evidence.
// The verifier stops at the missing record before any network call; no VERSION_CHECK_HOME and a dead proxy keep it
// off the network even if the wrapper regresses.
func TestSmokeWrapperReadsTheBuildRecordNextToItsEvidence(t *testing.T) {
	dir := t.TempDir()
	wrapper := filepath.Join("..", "..", "scripts", "test_minio_fixture.sh")
	lock := filepath.Join("..", "..", "deploy", "fixtures", "minio", "source.lock")
	smoke := filepath.Join(dir, "smoke.json")
	offline := append(os.Environ(), "VERSION_CHECK_HOME=", "HTTPS_PROXY=http://127.0.0.1:9", "https_proxy=http://127.0.0.1:9",
		"ALL_PROXY=http://127.0.0.1:9", "NO_PROXY=", "no_proxy=")
	run := func(args ...string) (int, string) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{wrapper, "--lock", lock, "--platforms", "linux/amd64,linux/arm64"}, args...)...)
		cmd.Env = offline
		output, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatalf("%v: %v %s", args, err, output)
		}
		return cmd.ProcessState.ExitCode(), string(output)
	}
	for _, form := range [][]string{{"--evidence", smoke}, {"--evidence=" + smoke}} {
		code, output := run(form...)
		if code != 1 || !strings.Contains(output, filepath.Join(dir, "build.json")) {
			t.Errorf("%v: wanted exit 1 at the missing %s, got %d: %s", form, filepath.Join(dir, "build.json"), code, output)
		}
	}
	first := filepath.Join(dir, "first", "smoke.json")
	if code, output := run("--evidence", first, "--evidence", smoke); code != 1 || !strings.Contains(output, filepath.Join(dir, "build.json")) {
		t.Errorf("two --evidence options: wanted exit 1 at the last one's missing %s, got %d: %s", filepath.Join(dir, "build.json"), code, output)
	}
	other := filepath.Join(dir, "other", "build.json")
	if code, output := run("--evidence", smoke, "--build", other); code != 1 || !strings.Contains(output, other) {
		t.Errorf("explicit --build: wanted exit 1 at the missing %s, got %d: %s", other, code, output)
	}
	if code, output := run(); code != 2 || !strings.Contains(output, "usage: scripts/test_minio_fixture.sh") {
		t.Errorf("no --evidence: wanted exit 2 and the usage line, got %d: %s", code, output)
	}
}

func TestSmokeCleansOwnImageAfterLoadOrEnvFileFailure(t *testing.T) {
	for _, stage := range []string{"load", "env"} {
		t.Run(stage, func(t *testing.T) {
			code := "from types import SimpleNamespace\nimport tempfile,json\n" +
				"m.check_documents=lambda *args,**kwargs: None\nm.official_identity=lambda: None\ncalls=[]\n" +
				"def cleanup(args,**kwargs):\n calls.append(args)\n if args[1:3]==['container','inspect']: return SimpleNamespace(returncode=1,stdout='',stderr='No such object')\n return SimpleNamespace(returncode=0,stdout='',stderr='')\n" +
				"m.subprocess.run=cleanup\ndef load(*args):\n if sys.argv[2]=='load': raise OSError('load rejected')\n return args[-1]\nm.docker_image=load\n" +
				"with tempfile.TemporaryDirectory() as tmp:\n" +
				" lock=m.Path(tmp)/'lock.json'; lock.write_text(json.dumps({'platforms':[{'platform':'linux/amd64','oci_manifest_sha256':'a'*64},{'platform':'linux/arm64','oci_manifest_sha256':'b'*64}]}))\n" +
				" build=m.Path(tmp)/'build.json'; build.write_text(json.dumps({'oci_archive':'unused','implementation_commit':'test','implementation_status':'provisional_uncommitted'}))\n" +
				" if sys.argv[2]=='env':\n  real_open=m.os.open\n  def reject(*args,**kwargs):\n   if str(args[0]).endswith('docker.env'): raise OSError('env file rejected')\n   return real_open(*args,**kwargs)\n  m.os.open=reject\n" +
				" args=SimpleNamespace(platforms='linux/amd64,linux/arm64',lock=str(lock),build=str(build),evidence=tmp+'/smoke.json')\n" +
				" try: m.smoke(args)\n except Exception as error:\n  assert ('load rejected' if sys.argv[2]=='load' else 'env file rejected') in str(error),error\n else: raise AssertionError('startup failure accepted')\n" +
				" assert not m.Path(args.evidence).exists()\n assert any(c[:3]==['docker','image','rm'] and c[-1].startswith('ent-harness-minio-fixture:') for c in calls),calls\n print('cleanup verified')"
			output, err := python(t, code, stage)
			if err != nil || !strings.Contains(output, "cleanup verified") {
				t.Fatalf("%s failure leaked image: %v %s", stage, err, output)
			}
		})
	}
}

func TestSmokeReportsCleanupFailureAlongsidePrimaryFailure(t *testing.T) {
	code := "from types import SimpleNamespace\nimport tempfile,json\n" +
		"m.check_documents=lambda *args,**kwargs: None\nm.official_identity=lambda: None\n" +
		"m.docker_image=lambda *args: args[-1]\n" +
		"def cleanup(args,**kwargs):\n if args[1:3]==['container','inspect']: return SimpleNamespace(returncode=1,stdout='',stderr='No such object')\n return SimpleNamespace(returncode=17,stdout='',stderr='cleanup denied')\nm.subprocess.run=cleanup\n" +
		"with tempfile.TemporaryDirectory() as tmp:\n" +
		" lock=m.Path(tmp)/'lock.json'; lock.write_text(json.dumps({'platforms':[{'platform':'linux/amd64','oci_manifest_sha256':'a'*64},{'platform':'linux/arm64','oci_manifest_sha256':'b'*64}]}))\n" +
		" build=m.Path(tmp)/'build.json'; build.write_text(json.dumps({'oci_archive':'unused','implementation_commit':'test','implementation_status':'provisional_uncommitted'}))\n" +
		" real_open=m.os.open\n def reject(*args,**kwargs):\n  if str(args[0]).endswith('docker.env'): raise OSError('env file rejected')\n  return real_open(*args,**kwargs)\n m.os.open=reject\n" +
		" args=SimpleNamespace(platforms='linux/amd64,linux/arm64',lock=str(lock),build=str(build),evidence=tmp+'/smoke.json')\n" +
		" try: m.smoke(args)\n except Exception as error:\n  assert 'env file rejected' in str(error) and 'cleanup denied' in str(error),error\n else: raise AssertionError('cleanup failure hidden')\n print('both failures surfaced')"
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "both failures surfaced") {
		t.Fatalf("cleanup failure hidden: %v %s", err, output)
	}
}

func TestSmokeRemovesUniqueNamedContainerAfterPartialStart(t *testing.T) {
	code := "from types import SimpleNamespace\nimport tempfile,json\n" +
		"m.check_documents=lambda *args,**kwargs: None\nm.official_identity=lambda: None\nm.docker_image=lambda *args: args[-1]\n" +
		"started=[]\nlabels=[]\nremoved=[]\n" +
		"def launch(*args,**kwargs):\n if args[:2]==('docker','run'):\n  if '--name' in args: started.append(args[args.index('--name')+1])\n  if '--label' in args: labels.append(args[args.index('--label')+1].split('=',1)[1])\n  raise OSError('partial docker start')\n raise AssertionError(args)\n" +
		"def cleanup(args,**kwargs):\n removed.append(args)\n if args[1:3]==['container','inspect']: return SimpleNamespace(returncode=0,stdout=labels[0],stderr='')\n return SimpleNamespace(returncode=0,stdout='',stderr='')\n" +
		"m.command=launch\nm.subprocess.run=cleanup\n" +
		"with tempfile.TemporaryDirectory() as tmp:\n" +
		" lock=m.Path(tmp)/'lock.json'; lock.write_text(json.dumps({'platforms':[{'platform':'linux/amd64','oci_manifest_sha256':'a'*64},{'platform':'linux/arm64','oci_manifest_sha256':'b'*64}]}))\n" +
		" build=m.Path(tmp)/'build.json'; build.write_text(json.dumps({'oci_archive':'unused','implementation_commit':'test','implementation_status':'provisional_uncommitted'}))\n" +
		" args=SimpleNamespace(platforms='linux/amd64,linux/arm64',lock=str(lock),build=str(build),evidence=tmp+'/smoke.json')\n" +
		" try: m.smoke(args)\n except ValueError as error: assert 'partial docker start' in str(error),error\n else: raise AssertionError('partial start accepted')\n" +
		" assert len(started)==1 and started[0].startswith('ent-harness-minio-fixture-'),started\n" +
		" assert ['docker','rm','-f',started[0]] in removed,removed\n" +
		" assert not m.Path(args.evidence).exists()\n print('unique partial-start cleanup verified')"
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "unique partial-start cleanup verified") {
		t.Fatalf("partial Docker start leaked container: %v %s", err, output)
	}
}

func TestSmokeNeverRemovesUnownedContainerOnNameCollision(t *testing.T) {
	code := "from types import SimpleNamespace; calls=[]; " +
		"exec('def probe(args,**kwargs):\\n calls.append(args)\\n if args[1:3]==[\"container\",\"inspect\"]: return SimpleNamespace(returncode=0,stdout=\"another-run\",stderr=\"\")\\n return SimpleNamespace(returncode=0,stdout=\"\",stderr=\"\")'); " +
		"m.subprocess.run=probe; failures=m.cleanup_docker('ent-harness-minio-fixture:ours','ent-harness-minio-fixture-ours','ours',True); " +
		"assert any('collision' in message for message in failures),failures; assert ['docker','rm','-f','ent-harness-minio-fixture-ours'] not in calls,calls; print('foreign container preserved')"
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "foreign container preserved") {
		t.Fatalf("foreign Docker container removed: %v %s", err, output)
	}
}

func TestLoopbackSmokeIgnoresProxyAndRejectsRedirect(t *testing.T) {
	code := `import http.server,threading,os
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def do_GET(self):
  if self.path.endswith('/redirect'):
   self.send_response(302); self.send_header('Location','/off-origin'); self.end_headers()
  else:
   self.send_response(200); self.end_headers(); self.wfile.write(b'escaped')
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
base='http://127.0.0.1:'+str(server.server_port)
os.environ['http_proxy']='http://127.0.0.1:1'; os.environ['no_proxy']=''
try:
 assert m.wait_health(base+'/minio/health/live',attempts=1,interval=0)
 try: m.signed_request('GET',base+'/redirect','fixturekey','fixturesecret')
 except (ValueError,m.urllib.error.HTTPError): pass
 else: raise AssertionError('redirect followed by signed request')
 assert not m.wait_health(base+'/redirect',attempts=1,interval=0),'redirected health accepted'
 print('proxy bypass and redirect rejection verified')
finally: server.shutdown(); server.server_close()`
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "proxy bypass and redirect rejection verified") {
		t.Fatalf("loopback HTTP escaped origin: %v %s", err, output)
	}
}

func TestRejectsReportedRuntimeArchitectureDrift(t *testing.T) {
	platform := map[string]any{"platform": "linux/amd64", "runtime_architecture": "arm64",
		"health_live": true, "signed_bucket_create": true, "signed_put": true, "signed_get": true, "byte_match": true,
		"payload_sha256":  "68a9815bc8ce0c2aee771055a504bcb02dc92dec36253886feab4000d32059a8",
		"download_sha256": "68a9815bc8ce0c2aee771055a504bcb02dc92dec36253886feab4000d32059a8"}
	encoded, _ := json.Marshal(platform)
	output, err := python(t, "m.check_smoke_result(json.loads(sys.argv[2]))", string(encoded))
	if err == nil || !strings.Contains(output, "ValueError: runtime architecture") {
		t.Fatalf("wrong runtime architecture accepted: %v %s", err, output)
	}
}

func TestRejectsForgedOCIInventory(t *testing.T) {
	code := "data,index,platforms,blobs=m.package({'linux/amd64':b'AMD64','linux/arm64':b'ARM64'},b'GNU AFFERO license',1757268130); m.check_blob_inventory(['f'*64]+blobs[1:],blobs)"
	output, err := python(t, code)
	if err == nil || !strings.Contains(output, "ValueError: OCI blob inventory") {
		t.Fatalf("forged blob inventory accepted: %v %s", err, output)
	}
}

func TestRejectsUnverifiableGoBuildInfoClaim(t *testing.T) {
	code := "m.check_go_build_info({'linux/amd64':{'go_version':'forged'}},{'linux/amd64':{'go_version':'go1.27.1'}})"
	output, err := python(t, code)
	if err == nil || !strings.Contains(output, "ValueError: Go build info") {
		t.Fatalf("unverified build info accepted: %v %s", err, output)
	}
}

func TestCurrentCompilerRequiresExplicitHistoricalBinding(t *testing.T) {
	code := `raw='/tmp/minio: go1.27.5\n\tpath\tgithub.com/minio/minio\n\tmod\tgithub.com/minio/minio\t(devel)\t\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tCGO_ENABLED=0\n\tbuild\t-trimpath=true\n'
assert m.normalize_go_build_info(raw,'linux/amd64')['go_version']=='go1.27.5'
historical=raw.replace('go1.27.5','go1.27.1')
assert m.normalize_go_build_info(historical,'linux/amd64',expected_go_version='1.27.1')['go_version']=='go1.27.1'
for output,expected in ((historical,'1.27.5'),(raw,'1.27.1'),(raw.replace('go1.27.5','go1.27.0'),'1.27.5')):
 try: m.normalize_go_build_info(output,'linux/amd64',expected_go_version=expected)
 except ValueError as error: assert 'compiler version mismatch' in str(error),error
 else: raise AssertionError('wrong compiler accepted for '+expected)
print('current and historical compiler bindings are exact')`
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "current and historical compiler bindings are exact") {
		t.Fatalf("compiler binding policy failed: %v %s", err, output)
	}
}

func TestGoBuildInfoRecordsOnlyEmittedImmutableFields(t *testing.T) {
	code := `raw='/tmp/build-one/minio: go1.27.1\n\tpath\tgithub.com/minio/minio\n\tmod\tgithub.com/minio/minio\tv0.0.0-20250907161309-07c3a429bfed\t\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tCGO_ENABLED=0\n\tbuild\t-trimpath=true\n\tbuild\tvcs.revision='+m.COMMIT+'\n\tbuild\tvcs.modified=false\n'
info=m.normalize_go_build_info(raw,'linux/amd64',expected_go_version='1.27.1')
assert info['go_version']=='go1.27.1' and info['main_path']=='github.com/minio/minio'
assert info['main_module']=={'path':'github.com/minio/minio','version':'v0.0.0-20250907161309-07c3a429bfed'}
assert info['build_settings']['vcs.revision']==m.COMMIT and 'vcs.time' not in info['build_settings']
assert '/tmp/' not in json.dumps(info)
print('normalized build info retained immutable emitted fields')`
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "normalized build info retained immutable emitted fields") {
		t.Fatalf("Go build info normalization failed: %v %s", err, output)
	}
}

func TestGoBuildInfoRejectsWrongVersionArchModuleAndVCS(t *testing.T) {
	for _, change := range []string{"go_version", "GOARCH", "main_path", "vcs.revision"} {
		t.Run(change, func(t *testing.T) {
			code := `raw='/tmp/minio: go1.27.1\n\tpath\tgithub.com/minio/minio\n\tmod\tgithub.com/minio/minio\tv0.0.0-20250907161309-07c3a429bfed\t\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tCGO_ENABLED=0\n\tbuild\t-trimpath=true\n\tbuild\tvcs.revision='+m.COMMIT+'\n\tbuild\tvcs.modified=false\n'
actual=m.normalize_go_build_info(raw,'linux/amd64',expected_go_version='1.27.1')
record=json.loads(json.dumps(actual))
field=sys.argv[2]
if field in ('GOARCH','vcs.revision'): record['build_settings'][field]='forged'
else: record[field]='forged'
m.check_go_build_info({'linux/amd64':record,'linux/arm64':actual},{'linux/amd64':actual,'linux/arm64':actual})`
			output, err := python(t, code, change)
			if err == nil || !strings.Contains(output, "ValueError: Go build info") {
				t.Fatalf("mutated %s accepted: %v %s", change, err, output)
			}
		})
	}
}

func TestRetainedOCIBinariesIndependentlyYieldGoBuildInfo(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/minio/minio\n\ngo 1.27.5\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	goBinary := filepath.Join(runtime.GOROOT(), "bin", "go")
	paths := []string{}
	for _, arch := range []string{"amd64", "arm64"} {
		binary := filepath.Join(root, arch)
		cmd := exec.Command(goBinary, "build", "-trimpath", "-o", binary, ".")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compile tiny %s fixture: %v %s", arch, err, output)
		}
		paths = append(paths, binary)
	}
	code := `binaries={'linux/amd64':m.Path(sys.argv[2]).read_bytes(),'linux/arm64':m.Path(sys.argv[3]).read_bytes()}
data,index,platforms,blobs=m.package(binaries,b'GNU AFFERO license',1757268130)
archive=m.Path(sys.argv[4]); archive.write_bytes(data)
lock={'oci_index_sha256':index,'platforms':platforms,'go_version':'1.27.5'}
digest,inventory,info=m.verify_oci(archive,lock,go=sys.argv[5])
assert digest==m.sha(data) and inventory==blobs
assert {key:value['build_settings']['GOARCH'] for key,value in info.items()}=={'linux/amd64':'amd64','linux/arm64':'arm64'}
assert all(value['go_version']=='go1.27.5' and value['main_path']=='github.com/minio/minio' for value in info.values())
m.check_go_build_info(info,m.verify_oci(archive,lock,go=sys.argv[5])[2])
lock['go_version']='1.27.1'
try: m.verify_oci(archive,lock,go=sys.argv[5])
except ValueError as error: assert 'compiler version mismatch' in str(error),error
else: raise AssertionError('wrong lock compiler accepted')
lock['go_version']='1.27.5'
info['linux/amd64']['build_settings']['GOARCH']='forged'
m.check_go_build_info(info,m.verify_oci(archive,lock,go=sys.argv[5])[2])`
	output, err := python(t, code, paths[0], paths[1], filepath.Join(root, "tiny-oci.tar"), goBinary)
	if err == nil || !strings.Contains(output, "ValueError: Go build info") || strings.Contains(output, "AssertionError") {
		t.Fatalf("altered recorded Go info accepted or extraction failed: %v %s", err, output)
	}
}

func TestOCIRejectsDuplicateOuterTarMember(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "duplicate.tar")
	code := "import tarfile,io; data,index,platforms,blobs=m.package({'linux/amd64':b'AMD64','linux/arm64':b'ARM64'},b'GNU AFFERO license',1757268130); open(sys.argv[2],'wb').write(data); content=m.canonical({'imageLayoutVersion':'1.0.0'}); f=tarfile.open(sys.argv[2],'a'); i=tarfile.TarInfo('oci-layout'); i.size=len(content); f.addfile(i,io.BytesIO(content)); f.close(); m.verify_oci(sys.argv[2],{'oci_index_sha256':index,'platforms':platforms})"
	output, err := python(t, code, archive)
	if err == nil || !strings.Contains(output, "ValueError: duplicate OCI tar member") {
		t.Fatalf("duplicate tar member accepted: %v %s", err, output)
	}
}

func TestOCIRejectsUnsafeInnerTarMember(t *testing.T) {
	code := "import tarfile,io; data=m.tar_bytes([('../escape',b'x',0o644),('minio',b'binary',0o755),('LICENSE',b'GNU AFFERO',0o644),('SOURCE-NOTICE',b'notice',0o644)],1757268130); f=tarfile.open(fileobj=io.BytesIO(data)); m.check_layer_members(f)"
	output, err := python(t, code)
	if err == nil || !strings.Contains(output, "ValueError: unsafe OCI layer member") {
		t.Fatalf("traversal accepted: %v %s", err, output)
	}
	code = "import tarfile,io; buf=io.BytesIO(); f=tarfile.open(fileobj=buf,mode='w'); i=tarfile.TarInfo('minio'); i.type=tarfile.SYMTYPE; i.linkname='/etc/passwd'; f.addfile(i); f.close(); f=tarfile.open(fileobj=io.BytesIO(buf.getvalue())); m.check_layer_members(f)"
	output, err = python(t, code)
	if err == nil || !strings.Contains(output, "ValueError: unsafe OCI layer member") {
		t.Fatalf("symlink accepted: %v %s", err, output)
	}
}

func TestOCIRejectsDuplicateInnerTarMember(t *testing.T) {
	code := "import tarfile,io; data=m.tar_bytes([('minio',b'binary',0o755),('LICENSE',b'GNU AFFERO',0o644),('SOURCE-NOTICE',b'notice',0o644),('minio',b'forged',0o755)],1757268130); f=tarfile.open(fileobj=io.BytesIO(data)); m.check_layer_members(f)"
	output, err := python(t, code)
	if err == nil || !strings.Contains(output, "ValueError: unsafe OCI layer member") {
		t.Fatalf("duplicate inner OCI member accepted: %v %s", err, output)
	}
}

func TestGitRejectsLocalRewriteAndIgnoresInjectedGlobalRewrite(t *testing.T) {
	code := `import tempfile,os
with tempfile.TemporaryDirectory() as temp:
 m.git('init','-q',cwd=temp)
 m.git('remote','add','origin',m.ORIGIN,cwd=temp)
 config=m.Path(temp)/'global-config'
 config.write_text('[url "https://evil.invalid/"]\n insteadOf = https://github.com/\n')
 os.environ['GIT_CONFIG_GLOBAL']=str(config)
 os.environ['GIT_CONFIG_COUNT']='1'
 os.environ['GIT_CONFIG_KEY_0']='url.https://evil.invalid/.insteadOf'
 os.environ['GIT_CONFIG_VALUE_0']='https://github.com/'
 m.check_origin(temp)
 m.git('config','--local','url.https://evil.invalid/.insteadOf','https://github.com/',cwd=temp)
 try: m.check_origin(temp)
 except ValueError as error: assert 'origin URL rewritten' in str(error),error
 else: raise AssertionError('local rewrite accepted')
 print('actual Git URL rewrite resisted')`
	output, err := python(t, code)
	if err != nil || !strings.Contains(output, "actual Git URL rewrite resisted") {
		t.Fatalf("URL rewrite was not rejected: %v %s", err, output)
	}
}

func TestRealHealthOnlySignedPUTFailureCleansUp(t *testing.T) {
	build := os.Getenv("MINIO_FIXTURE_BUILD")
	if os.Getenv("MINIO_FIXTURE_REAL_SMOKE") != "1" || build == "" {
		t.Skip("requires Rancher Docker and MINIO_FIXTURE_BUILD, a build record whose two OCI archives are retained")
	}
	code := `from types import SimpleNamespace
import tempfile
root=m.Path(m.__file__).resolve().parents[2]
original=m.signed_request
def wrong_secret(method,url,key,secret,payload=b''):
 return original(method,url,key,secret+('wrong' if method=='PUT' and payload else ''),payload)
m.signed_request=wrong_secret
with tempfile.TemporaryDirectory() as temp:
 evidence=m.Path(temp)/'must-not-exist.json'
 args=SimpleNamespace(platforms='linux/amd64,linux/arm64',lock=str(root/'deploy/fixtures/minio/source.lock'),build=str(root/sys.argv[2]),evidence=str(evidence))
 try: m.smoke(args)
 except ValueError as error: assert 'signed PUT failed: HTTP Error 403' in str(error),error
 else: raise AssertionError('failed signed PUT accepted')
 assert not evidence.exists(),'health-only smoke evidence emitted'
 assert m.command('docker','image','ls','--format','{{.Repository}}:{{.Tag}}','ent-harness-minio-fixture')=='','fixture image not cleaned'
 print('health-only PUT failure and cleanup verified')`
	output, err := python(t, code, build)
	if err != nil || !strings.Contains(output, "health-only PUT failure and cleanup verified") {
		t.Fatalf("failed signed PUT not rejected: %v %s", err, output)
	}
}

// excludedFromCheckout names what a clean checkout lacks: the top-level artifacts, .git, .worktrees, node_modules and
// .kilo, and any path with __pycache__. rel is slash-separated.
func excludedFromCheckout(rel string) bool {
	first, _, _ := strings.Cut(rel, "/")
	switch first {
	case "artifacts", ".git", ".worktrees", "node_modules", ".kilo":
		return true
	}
	return strings.Contains(rel, "__pycache__")
}

// checkoutFiles lists the files of a clean checkout of repo: tracked files plus untracked, unignored ones.
func checkoutFiles(repo string) ([]string, error) {
	output, err := exec.Command("git", "-C", repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files in %s: %w", repo, err)
	}
	seen := map[string]bool{}
	var files []string
	for _, name := range strings.Split(string(output), "\x00") {
		if name == "" || seen[name] || excludedFromCheckout(name) {
			continue
		}
		seen[name] = true
		files = append(files, name)
	}
	return files, nil
}

// copyCleanCheckout copies the regular files of a clean checkout of repo into dst and returns how many it copied.
func copyCleanCheckout(repo, dst string) (int, error) {
	files, err := checkoutFiles(repo)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, name := range files {
		source := filepath.Join(repo, filepath.FromSlash(name))
		info, err := os.Lstat(source)
		if errors.Is(err, fs.ErrNotExist) {
			continue // listed, but deleted in the working tree
		}
		if err != nil {
			return count, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return count, err
		}
		mode := os.FileMode(0644)
		if info.Mode().Perm()&0111 != 0 {
			mode = 0755
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return count, err
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return count, err
		}
		if err := os.Chmod(target, mode); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

type listedPackage struct {
	Dir, ImportPath                             string
	GoFiles, TestGoFiles, XTestGoFiles          []string
	EmbedFiles, TestEmbedFiles, XTestEmbedFiles []string
}

// listPackages runs the toolchain's go list over root with the untagged build's file set. An error fails.
func listPackages(root string) ([]listedPackage, error) {
	command := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list",
		"-json=Dir,ImportPath,GoFiles,TestGoFiles,XTestGoFiles,EmbedFiles,TestEmbedFiles,XTestEmbedFiles", "./...")
	command.Dir = root
	command.Env = append(os.Environ(), "GOWORK=off")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("go list in %s: %w\n%s", root, err, stderr.String())
	}
	var pkgs []listedPackage
	decoder := json.NewDecoder(&stdout)
	for {
		var pkg listedPackage
		if err := decoder.Decode(&pkg); err == io.EOF {
			return pkgs, nil
		} else if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, pkg)
	}
}

const q = `["'` + "`" + `]`

// evidenceDir is the top-level directory of recorded evidence, which a clean checkout lacks.
const evidenceDir = "artifacts"

// nameRef matches the path forms of what a clean checkout lacks; the word "artifacts" in prose does not match.
var nameRef = regexp.MustCompile(`(?m)(^|[^A-Za-z0-9_.-])` + evidenceDir + `/|` + q + evidenceDir + q + `|` +
	`/` + evidenceDir + q + `|` + q + `\.git(` + q + `|/)|(^|[^A-Za-z0-9_.-])\.git/|/\.git` + q + `|` +
	`node_modules|\.kilo([^A-Za-z0-9_]|$)|\.worktrees|__pycache__`)

var (
	relToken  = regexp.MustCompile(`(\.\./)+[A-Za-z0-9_./-]+`)
	rootToken = regexp.MustCompile(`[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+`)
)

// goLiterals returns the string literals of Go source (comments are not read) and the paths of its
// filepath.Join calls whose arguments are all double-quoted literals.
func goLiterals(src []byte) (literals, joins []string) {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, func(token.Position, string) {}, 0)
	type item struct {
		tok token.Token
		lit string
	}
	var items []item
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		items = append(items, item{tok, lit})
		if tok == token.STRING {
			if value, err := strconv.Unquote(lit); err == nil {
				literals = append(literals, value)
			} else {
				literals = append(literals, lit)
			}
		}
	}
	for i := 0; i+4 < len(items); i++ {
		if items[i].lit != "filepath" || items[i+1].tok != token.PERIOD || items[i+2].lit != "Join" || items[i+3].tok != token.LPAREN {
			continue
		}
		var args []string
		j := i + 4
		for ; j < len(items) && items[j].tok == token.STRING && strings.HasPrefix(items[j].lit, `"`); j += 2 {
			value, err := strconv.Unquote(items[j].lit)
			if err != nil {
				break
			}
			args = append(args, value)
			if j+1 >= len(items) || items[j+1].tok != token.COMMA {
				j++
				break
			}
		}
		if len(args) > 0 && j < len(items) && items[j].tok == token.RPAREN {
			joins = append(joins, filepath.Join(args...))
		}
	}
	return literals, joins
}

// selectNested returns the sorted import paths of the packages whose tests can tell a clean checkout without
// artifacts from the real tree (spec rules a to d). root is the tree the listing came from.
func selectNested(root string, pkgs []listedPackage) []string {
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	root, _ = filepath.Abs(root)
	top := map[string]bool{}
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			top[entry.Name()] = true
		}
	}
	named := map[string]bool{} // resolved path -> its content matches nameRef
	fileNamesExcluded := func(path string) bool {
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return false
		}
		if value, ok := named[path]; ok {
			return value
		}
		info, err := os.Stat(path)
		value := false
		if err == nil && info.Mode().IsRegular() {
			if data, err := os.ReadFile(path); err == nil {
				value = nameRef.Match(data)
			}
		}
		named[path] = value
		return value
	}
	trim := func(token string) string { return strings.TrimRight(token, ".-/,") }
	namesFile := func(dir, text string, joins []string) bool {
		for _, tok := range relToken.FindAllString(text, -1) {
			if fileNamesExcluded(filepath.Join(dir, trim(tok))) {
				return true
			}
		}
		for _, tok := range rootToken.FindAllString(text, -1) {
			tok = trim(tok)
			if first, _, _ := strings.Cut(tok, "/"); top[first] && fileNamesExcluded(filepath.Join(root, filepath.FromSlash(tok))) {
				return true
			}
		}
		for _, joined := range joins {
			if fileNamesExcluded(filepath.Join(dir, joined)) {
				return true
			}
		}
		return false
	}
	var selected []string
	for _, pkg := range pkgs {
		if len(pkg.TestGoFiles)+len(pkg.XTestGoFiles) == 0 {
			continue
		}
		dir := pkg.Dir
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		pick := rel == "ci" || rel == "scripts" || strings.HasPrefix(rel, "ci/") || strings.HasPrefix(rel, "scripts/") // (d)
		read := func(name string) ([]byte, bool) {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				pick = true // unreadable: test it, the safe direction
			}
			return data, err == nil
		}
		testFiles := append(append([]string{}, pkg.TestGoFiles...), pkg.XTestGoFiles...)
		isTest := map[string]bool{}
		for _, name := range testFiles {
			isTest[name] = true
		}
		goFiles := append(append([]string{}, pkg.GoFiles...), testFiles...)
		embedded := append(append(append([]string{}, pkg.EmbedFiles...), pkg.TestEmbedFiles...), pkg.XTestEmbedFiles...)
		for _, name := range goFiles {
			data, ok := read(name)
			if !ok {
				continue
			}
			if nameRef.Match(data) || bytes.Contains(data, []byte(`"git"`)) { // (a) and (c)
				pick = true
			}
			literals, joins := goLiterals(data)
			text := strings.Join(literals, "\n")
			if isTest[name] {
				text = string(data) // (b): the whole text of a test file
			}
			if namesFile(dir, text, joins) {
				pick = true
			}
		}
		for _, name := range embedded {
			if data, ok := read(name); ok && nameRef.Match(data) {
				pick = true
			}
		}
		_ = filepath.WalkDir(filepath.Join(dir, "testdata"), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr == nil && entry.Type().IsRegular() {
				if data, err := os.ReadFile(path); err == nil && nameRef.Match(data) {
					pick = true
				}
			}
			return nil
		})
		if pick {
			selected = append(selected, pkg.ImportPath)
		}
	}
	sort.Strings(selected)
	return selected
}

func nestedPackages(root string) ([]string, error) {
	pkgs, err := listPackages(root)
	if err != nil {
		return nil, err
	}
	return selectNested(root, pkgs), nil
}

// checkNestedOutput fails unless every selected package reported ok and no package ran no tests.
func checkNestedOutput(output string, packages []string) error {
	if len(packages) == 0 {
		return errors.New("no packages selected: the nested run would prove nothing")
	}
	if strings.Contains(output, "[no tests to run]") {
		return errors.New("a package ran no tests")
	}
	for _, name := range packages {
		if !regexp.MustCompile(`(?m)^ok\s+` + regexp.QuoteMeta(name) + `(\s|$)`).MatchString(output) {
			return fmt.Errorf("package %s has no ok line", name)
		}
	}
	return nil
}

// nestedTimeout derives the nested go test -timeout from the outer test's deadline; it never raises it.
func nestedTimeout(remaining time.Duration, hasDeadline bool) (time.Duration, bool) {
	if !hasDeadline {
		return 10 * time.Minute, true
	}
	budget := remaining - 30*time.Second
	return budget, budget > 0
}

// runBounded runs cmd (built with exec.CommandContext on ctx) and returns its combined output. When ctx ends it kills
// the whole process group, since the test binaries are grandchildren holding the output pipe, and stops waiting for the
// pipe after 5 s.
func runBounded(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

func TestOfflineCleanCheckoutWithoutArtifacts(t *testing.T) {
	if os.Getenv("MINIO_FIXTURE_OFFLINE_CHILD") == "1" {
		return
	}
	root := t.TempDir()
	copied, err := copyCleanCheckout(filepath.Join("..", ".."), root)
	if err != nil {
		t.Fatal(err)
	}
	walked := 0
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel != "." && excludedFromCheckout(filepath.ToSlash(rel)) {
			t.Errorf("offline checkout contains %s", rel)
		}
		if entry.Type().IsRegular() {
			walked++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if walked != copied || copied == 0 {
		t.Fatalf("copy holds %d files, copyCleanCheckout returned %d", walked, copied)
	}
	for _, name := range []string{"go.mod", "go.sum", "ci/minio-fixture/fixture_test.go"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err != nil {
			t.Fatalf("clean checkout lacks %s: %v", name, err)
		}
	}
	packages, err := nestedPackages(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("copied %d files; nested packages (%d): %v", copied, len(packages), packages)
	if !slices.Contains(packages, "github.com/pingalert/agent-guard/ci/minio-fixture") {
		t.Fatalf("selection lacks ent-harness/ci/minio-fixture: %v", packages)
	}
	var remaining time.Duration
	deadline, hasDeadline := t.Deadline()
	if hasDeadline {
		remaining = time.Until(deadline)
	}
	budget, ok := nestedTimeout(remaining, hasDeadline)
	if !ok {
		t.Fatalf("outer test has %v left: too little for the nested run", remaining)
	}
	ctx := context.Background()
	if hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, remaining-10*time.Second)
		defer cancel()
	}
	args := append([]string{"test", "-count=1", "-timeout", budget.String()}, packages...)
	command := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), args...)
	command.Dir = root
	command.Env = append(os.Environ(), "MINIO_FIXTURE_OFFLINE_CHILD=1")
	start := time.Now()
	output, err := runBounded(ctx, command)
	t.Logf("nested run budget %v, took %v", budget, time.Since(start).Round(time.Second))
	if err != nil {
		t.Fatalf("clean checkout without artifacts failed: %v\n%s", err, output)
	}
	if err := checkNestedOutput(string(output), packages); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}

var implementationFiles = []string{
	"scripts/build_minio_fixture.sh", "scripts/test_minio_fixture.sh",
	"scripts/fixtures/verify_minio_fixture.py", "ci/minio-fixture/fixture_test.go",
	"deploy/fixtures/minio/Dockerfile", "deploy/fixtures/minio/source.lock",
	".github/workflows/ci.yml", "Makefile",
}

// implementationSource is the tree's own copy of an implementation file, or a stand-in when the tree lacks it (a
// public export has no .github/workflows/ci.yml). The binding checks hash whatever bytes a file holds.
func implementationSource(name string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", name))
	if os.IsNotExist(err) {
		if name != ".github/workflows/ci.yml" {
			return nil, err
		}
		return []byte("# stand-in for " + name + ", which this tree does not have\n"), nil
	}
	return data, err
}

func implementationRepository(t *testing.T, omitted string) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range implementationFiles {
		data, err := implementationSource(name)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("init", "-q")
	for _, name := range implementationFiles {
		if name != omitted {
			git("add", "--", name)
		}
	}
	git("-c", "user.name=T03 Test", "-c", "user.email=t03@example.invalid", "commit", "-qm", "fixture source")
	return root
}

func implementationEvidence(t *testing.T, root string) map[string]any {
	t.Helper()
	output, err := python(t, "print(json.dumps(m.implementation_evidence(sys.argv[2])))", root)
	if err != nil {
		t.Fatalf("implementation evidence: %v %s", err, output)
	}
	var evidence map[string]any
	if err := json.Unmarshal([]byte(output), &evidence); err != nil {
		t.Fatal(err)
	}
	return evidence
}

func checkImplementation(t *testing.T, root string, build, smoke map[string]any, want string) {
	t.Helper()
	first, _ := json.Marshal(build)
	second, _ := json.Marshal(smoke)
	output, err := python(t, "m.check_implementation_binding(json.loads(sys.argv[2]),json.loads(sys.argv[3]),sys.argv[4])", string(first), string(second), root)
	if want == "" && err != nil {
		t.Fatalf("committed implementation rejected: %v %s", err, output)
	}
	if want != "" && (err == nil || !strings.Contains(output, "ValueError: "+want)) {
		t.Fatalf("%s accepted: %v %s", want, err, output)
	}
}

func TestImplementationCommitBoundRequiresAllEightTrackedFiles(t *testing.T) {
	root := implementationRepository(t, "")
	build := implementationEvidence(t, root)
	if build["implementation_status"] != "commit_bound" || len(build["source_hashes"].(map[string]any)) != len(implementationFiles) {
		t.Fatalf("committed sources not bound: %v", build)
	}
	checkImplementation(t, root, build, build, "")
	output, err := python(t, "m.check_implementation_binding(json.loads(sys.argv[2]),json.loads(sys.argv[2]),sys.argv[3]); m.check_qa({'acceptance_decision':'pending_qa_review'})", mustJSON(t, build), root)
	if err == nil || !strings.Contains(output, "ValueError: qa-"+"agent acceptance required") {
		t.Fatalf("source binding auto-accepted QA: %v %s", err, output)
	}
	// Unrelated status commits may advance HEAD without changing the implementation.
	if err := os.WriteFile(filepath.Join(root, "status.json"), []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "status.json"}, {"-c", "user.name=T03 Test", "-c", "user.email=t03@example.invalid", "commit", "-qm", "status evidence"}} {
		if output, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	checkImplementation(t, root, build, build, "")
	if err := os.MkdirAll(filepath.Join(root, "artifacts"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "artifacts", "local-only.json"), []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	checkImplementation(t, root, build, build, "")
}

// TestImplementationRepositoryHoldsTheTreeSources: the temporary repository holds the tree's own bytes of every
// implementation file the tree has, and a stand-in only for one it lacks.
func TestImplementationRepositoryHoldsTheTreeSources(t *testing.T) {
	root := implementationRepository(t, "")
	present := 0
	for _, name := range implementationFiles {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", name))
		if errors.Is(err, fs.ErrNotExist) {
			if !strings.HasSuffix(name, "workflows/ci.yml") {
				t.Errorf("%s: the tree lacks it, and only the workflow may be replaced by a stand-in", name)
			}
			if !strings.HasPrefix(string(got), "# stand-in for "+name+",") {
				t.Errorf("%s: the tree lacks it and the repository holds %q", name, got)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		present++
		if !bytes.Equal(got, want) {
			t.Errorf("%s: the repository holds other bytes than the tree", name)
		}
	}
	if present < len(implementationFiles)-1 {
		t.Fatalf("the tree has %d of the %d implementation files", present, len(implementationFiles))
	}
	if _, err := implementationSource("no-such-dir/missing-file"); err == nil {
		t.Error("a missing file that is not the workflow got a stand-in")
	}
}

// TestArchiveIntegrationChecksTheArchiveAgainstTheLock: the loader script of the archive integration test refuses an
// archive whose sha256 is not the lock's, before it loads anything. The script runs up to that check, in a temporary
// tree, with no Docker; a lock that names the archive's sha256 lets it through.
func TestArchiveIntegrationChecksTheArchiveAgainstTheLock(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "internal", "shared", "audit", "archive", "integration_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(source), "script := `")
	script, _, closed := strings.Cut(after, "`")
	prefix, _, loads := strings.Cut(script, "entry = ")
	if !found || !closed || !loads || !strings.Contains(prefix, "sys.exit(") {
		t.Fatal("the loader script has no refusal before it loads the archive")
	}
	root := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	verifier, err := os.ReadFile(filepath.Join("..", "..", "scripts", "fixtures", "verify_minio_fixture.py"))
	if err != nil {
		t.Fatal(err)
	}
	lockData, err := os.ReadFile(filepath.Join("..", "..", "deploy", "fixtures", "minio", "source.lock"))
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("not the locked archive\n")
	write("scripts/fixtures/verify_minio_fixture.py", verifier)
	write("deploy/fixtures/minio/source.lock", lockData)
	write("deploy/local/generated/minio/oci-layout.tar", archive)
	run := func() (string, error) {
		cmd := exec.Command("python3", "-B", "-c", prefix, "tag", "linux/amd64")
		cmd.Dir = root
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	if output, err := run(); err == nil || !strings.Contains(output, "does not match source.lock") {
		t.Fatalf("an archive that is not the locked one was accepted: %v %s", err, output)
	}
	var lock map[string]any
	if err := json.Unmarshal(lockData, &lock); err != nil {
		t.Fatal(err)
	}
	lock["oci_archive_sha256"] = fmt.Sprintf("%x", sha256.Sum256(archive))
	matching, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	write("deploy/fixtures/minio/source.lock", matching)
	if output, err := run(); err != nil {
		t.Fatalf("the archive the lock names was refused: %v %s", err, output)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestImplementationSourceMutationRejectsQA(t *testing.T) {
	root := implementationRepository(t, "")
	build := implementationEvidence(t, root)
	path := filepath.Join(root, "scripts/fixtures/verify_minio_fixture.py")
	if err := os.WriteFile(path, []byte("# altered verifier\n"), 0644); err != nil {
		t.Fatal(err)
	}
	checkImplementation(t, root, build, build, "source hash")
	provisional := implementationEvidence(t, root)
	if provisional["implementation_status"] != "provisional_uncommitted" || !strings.Contains(mustJSON(t, provisional["implementation_reason"]), "modified: scripts/fixtures/verify_minio_fixture.py") {
		t.Fatalf("modified verifier falsely marked committed: %v", provisional)
	}
}

func TestImplementationCommitMustBeAncestorOfCurrentHEAD(t *testing.T) {
	root := implementationRepository(t, "")
	git := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("checkout", "-qb", "alternate")
	if err := os.WriteFile(filepath.Join(root, "alternate.json"), []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", "alternate.json")
	git("-c", "user.name=T03 Test", "-c", "user.email=t03@example.invalid", "commit", "-qm", "alternate evidence")
	build := implementationEvidence(t, root)
	git("checkout", "-q", "-b", "current", "HEAD~1")
	checkImplementation(t, root, build, build, "implementation commit")
}

func TestCurrentHEADDriftRejectsRestoredWorkingBytes(t *testing.T) {
	for _, name := range []string{"Makefile", "scripts/fixtures/verify_minio_fixture.py", "deploy/fixtures/minio/source.lock", ".github/workflows/ci.yml"} {
		t.Run(name, func(t *testing.T) {
			root := implementationRepository(t, "")
			build := implementationEvidence(t, root)
			path := filepath.Join(root, name)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(append([]byte{}, original...), []byte("\n# changed in current HEAD\n")...), 0644); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"add", "--", name}, {"-c", "user.name=T03 Test", "-c", "user.email=t03@example.invalid", "commit", "-qm", "changed implementation"}} {
				if output, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v %s", args, err, output)
				}
			}
			if err := os.WriteFile(path, original, 0644); err != nil {
				t.Fatal(err)
			}
			checkImplementation(t, root, build, build, "current HEAD blob")
		})
	}
}

func TestUntrackedImplementationSourceIsProvisional(t *testing.T) {
	for _, omitted := range []string{"scripts/fixtures/verify_minio_fixture.py", "ci/minio-fixture/fixture_test.go"} {
		t.Run(omitted, func(t *testing.T) {
			root := implementationRepository(t, omitted)
			build := implementationEvidence(t, root)
			if build["implementation_status"] != "provisional_uncommitted" || !strings.Contains(mustJSON(t, build["implementation_reason"]), "untracked: "+omitted) {
				t.Fatalf("untracked source not reported: %v", build)
			}
			checkImplementation(t, root, build, build, "implementation status")
		})
	}
}

func TestWrongImplementationCommitRejectsQA(t *testing.T) {
	root := implementationRepository(t, "")
	build := implementationEvidence(t, root)
	build["implementation_commit"] = strings.Repeat("0", 40)
	checkImplementation(t, root, build, build, "implementation commit")
}

func TestMissingOrModifiedSourceHashesRejectQA(t *testing.T) {
	for _, change := range []string{"missing", "modified"} {
		t.Run(change, func(t *testing.T) {
			root := implementationRepository(t, "")
			build := implementationEvidence(t, root)
			hashes := build["source_hashes"].(map[string]any)
			want := "source_hashes"
			if change == "missing" {
				delete(hashes, "Makefile")
			} else {
				hashes["Makefile"] = strings.Repeat("f", 64)
			}
			if change == "modified" {
				want = "source hash"
			}
			checkImplementation(t, root, build, build, want)
		})
	}
}

func TestSmokeMustBindSameImplementation(t *testing.T) {
	root := implementationRepository(t, "")
	build := implementationEvidence(t, root)
	smoke := implementationEvidence(t, root)
	smoke["source_hashes"].(map[string]any)["Makefile"] = strings.Repeat("f", 64)
	checkImplementation(t, root, build, smoke, "smoke implementation")
}

func writeFile(t *testing.T, root, name, data string, mode os.FileMode) {
	t.Helper()
	target := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, mode); err != nil {
		t.Fatal(err)
	}
}

func TestCopyCleanCheckout(t *testing.T) {
	repo := t.TempDir()
	tracked := map[string]string{
		"go.mod": "module example.invalid/m\n", "keep.txt": "keep\n", "run.sh": "#!/bin/sh\n", ".gitignore": "*.log\n",
		evidenceDir + "/a.json": "{}\n", "node_modules/m.js": "m\n", ".kilo/k.txt": "k\n", "sub/__pycache__/x.pyc": "x\n",
		"gone.txt": "gone\n",
	}
	var names []string
	for name, data := range tracked {
		mode := os.FileMode(0644)
		if name == "run.sh" {
			mode = 0755
		}
		writeFile(t, repo, name, data, mode)
		names = append(names, name)
	}
	if err := os.Symlink("keep.txt", filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	git("init", "-q")
	git(append([]string{"add", "--", "link"}, names...)...)
	git("-c", "user.name=Copy Test", "-c", "user.email=copy@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "tracked")
	if err := os.Remove(filepath.Join(repo, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, repo, "new.txt", "new\n", 0644)
	writeFile(t, repo, "debug.log", "log\n", 0644)

	dst := t.TempDir()
	count, err := copyCleanCheckout(repo, dst)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	err = filepath.WalkDir(dst, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(dst, path)
		got = append(got, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".gitignore", "go.mod", "keep.txt", "new.txt", "run.sh"}
	if strings.Join(got, ",") != strings.Join(want, ",") || count != len(want) {
		t.Fatalf("copy holds %v (count %d), want %v", got, count, want)
	}
	for _, name := range want {
		a, errA := os.ReadFile(filepath.Join(repo, name))
		b, errB := os.ReadFile(filepath.Join(dst, name))
		if errA != nil || errB != nil || string(a) != string(b) {
			t.Fatalf("%s differs: %v %v", name, errA, errB)
		}
	}
	for name, mode := range map[string]os.FileMode{"run.sh": 0755, "keep.txt": 0644} {
		info, err := os.Stat(filepath.Join(dst, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s mode %v (%v), want %v", name, info, err, mode)
		}
	}
}

func TestNestedPackagesSelection(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.invalid/nested\n\ngo 1.22\n",
		// selected
		"a/a_test.go":         "package a\n\nvar x = \"" + evidenceDir + "/x.json\"\n",
		"c/c_test.go":         "package c\n",
		"c/testdata/f.json":   "{\"p\": \"node_modules\"}\n",
		"d/d_test.go":         "package d\n",
		"d/d.go":              "package d\n\nvar x = \".git\"\n",
		"e/e_test.go":         "package e\n",
		"e/e.go":              "package e\n\nimport _ \"embed\"\n\n//go:embed e.txt\nvar s string\n",
		"e/e.txt":             "see .kilo/x\n",
		"f/f_test.go":         "package f\n\nvar p = \"../scripts/x.sh\"\n",
		"scripts/x.sh":        "#!/bin/sh\ncat " + evidenceDir + "/x\n",
		"h/h_test.go":         "package h\n\nvar x = filepath.Join(\"..\", \"deploy\", \"y.yaml\")\n",
		"deploy/y.yaml":       "path: __pycache__\n",
		"i/i_test.go":         "package i\n\nvar x = \"deploy/y.yaml\"\n",
		"j/j_test.go":         "package j\n\nfunc f() { exec.Command(\"git\", \"status\") }\n",
		"p/p_test.go":         "package p\n\nvar x = \".worktrees\"\n",
		"ci/n/n_test.go":      "package n\n",
		"scripts/o/o_test.go": "package o\n",
		"r/r_test.go":         "package r\n\n// see scripts/x.sh.\n",
		"s/s_test.go":         "package s\n",
		"s/s.go":              "package s\n\nvar p = \"../scripts/x.sh\"\n",
		"u/u_test.go":         "package u\n\nvar x = \"../../artifacts\"\n",
		// not selected
		"b/b_test.go":             "package b\n\n// the three artifacts of one version\nvar x = \"ci-artifacts/x\"\nvar y = \"my_artifacts/y\"\n",
		"g/g_test.go":             "package g\n\nvar x = \"../scripts/clean.sh\"\n",
		"scripts/clean.sh":        "#!/bin/sh\necho clean\n",
		"k/k_test.go":             "package k\n\nvar x = \".github/workflows/x.yml\"\nvar y = \".gitignore\"\n",
		"l/l_test.go":             "package l\n",
		"l/l_integration_test.go": "//go:build integration\n\npackage l\n\nvar x = \"" + evidenceDir + "/x\"\n",
		"m/m.go":                  "package m\n\nvar x = \"" + evidenceDir + "/x\"\n",
		"q/testdata/z.json":       "{\"p\": \"" + evidenceDir + "/x\"}\n",
		"t/t_test.go":             "package t\n",
		"t/t.go":                  "package t\n\n// reads ../scripts/x.sh later\nvar _ = 1\n",
	}
	for name, data := range files {
		writeFile(t, root, name, data, 0644)
	}
	got, err := nestedPackages(root)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, dir := range []string{"a", "c", "d", "e", "f", "h", "i", "j", "p", "ci/n", "scripts/o", "r", "s", "u"} {
		want = append(want, "example.invalid/nested/"+dir)
	}
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("selected\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestNestedPackagesOfTheRealTree(t *testing.T) {
	const self = "github.com/pingalert/agent-guard/ci/minio-fixture"
	pkgs, err := listPackages(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := nestedPackages(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("selected %d packages: %v", len(selected), selected)
	in := map[string]bool{}
	for _, name := range selected {
		in[name] = true
	}
	if !in[self] {
		t.Fatalf("%s is not selected", self)
	}
	withTests := 0
	for _, pkg := range pkgs {
		tests := append(append([]string{}, pkg.TestGoFiles...), pkg.XTestGoFiles...)
		if len(tests) == 0 {
			continue
		}
		withTests++
		dir := filepath.ToSlash(strings.TrimPrefix(pkg.ImportPath, "ent-harness/"))
		if (strings.HasPrefix(dir, "ci/") || strings.HasPrefix(dir, "scripts/")) && !in[pkg.ImportPath] {
			t.Errorf("%s is under ci/ or scripts/ and not selected", pkg.ImportPath)
		}
		for _, name := range tests {
			data, err := os.ReadFile(filepath.Join(pkg.Dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte("\""+evidenceDir+"/")) && !in[pkg.ImportPath] {
				t.Errorf("%s names the %s directory in %s and is not selected", pkg.ImportPath, evidenceDir, name)
			}
		}
	}
	if len(selected) == 0 || 2*len(selected) >= withTests {
		t.Fatalf("selected %d of %d packages with tests: empty or not narrowed", len(selected), withTests)
	}
}

func TestCheckNestedOutput(t *testing.T) {
	pkgs := []string{"example.invalid/a", "example.invalid/b"}
	ok := "ok  \texample.invalid/a\t0.1s\nok  \texample.invalid/b\t0.2s\n"
	for _, tc := range []struct {
		name, output string
		pkgs         []string
		fail         bool
	}{
		{"every package ok", ok, pkgs, false},
		{"one package missing", "ok  \texample.invalid/a\t0.1s\n", pkgs, true},
		{"no tests to run", ok + "ok  \texample.invalid/c\t0.1s [no tests to run]\n", pkgs, true},
		{"prefix is not a match", "ok  \texample.invalid/a-other\t0.1s\n", []string{"example.invalid/a"}, true},
		{"empty package list", ok, nil, true},
	} {
		err := checkNestedOutput(tc.output, tc.pkgs)
		if (err != nil) != tc.fail {
			t.Errorf("%s: error %v, want failure %v", tc.name, err, tc.fail)
		}
	}
}

func TestNestedTimeout(t *testing.T) {
	for _, tc := range []struct {
		remaining time.Duration
		deadline  bool
		want      time.Duration
		ok        bool
	}{
		{10 * time.Minute, true, 9*time.Minute + 30*time.Second, true},
		{31 * time.Second, true, time.Second, true},
		{30 * time.Second, true, 0, false},
		{0, false, 10 * time.Minute, true},
		{time.Hour, false, 10 * time.Minute, true},
	} {
		got, ok := nestedTimeout(tc.remaining, tc.deadline)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("nestedTimeout(%v, %v) = %v, %v; want %v, %v", tc.remaining, tc.deadline, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRunBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & sleep 30")
	start := time.Now()
	_, err := runBounded(ctx, cmd)
	elapsed := time.Since(start)
	if cmd.Process == nil {
		t.Fatalf("command did not start: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
	if err == nil {
		t.Fatal("a killed command passed")
	}
	if elapsed >= 10*time.Second {
		t.Fatalf("runBounded returned after %v, want under 10s", elapsed)
	}
	// The kill is asynchronous for the reparented sleepers: poll for up to 2s before asserting no process is left.
	var last error
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if last = syscall.Kill(-pid, 0); last == syscall.ESRCH {
			return
		}
	}
	t.Fatalf("process group %d still alive after runBounded: %v", pid, last)
}
