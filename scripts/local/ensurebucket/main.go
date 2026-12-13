// Command ensurebucket creates the local demo stack's private object-store bucket
// through the repository's own S3 client: object.NewWithConfig and
// EnsurePrivateBucket (internal/shared/storage/object). scripts/local_compose.py ensure-bucket
// runs it with `go run ./scripts/local/ensurebucket` against the host-published MinIO
// (http://127.0.0.1:19000; plain HTTP is accepted only for loopback, with no allowlist).
//
// Input comes only from the environment, never argv:
//
//	ENSURE_BUCKET_ENDPOINT    object store endpoint
//	ENSURE_BUCKET_NAME        bucket name
//	ENSURE_BUCKET_ACCESS_KEY  access key id
//	ENSURE_BUCKET_SECRET_KEY  secret key
//
// A missing or blank variable exits 2 naming it, before any request. A configuration the store
// client refuses, or a request the store rejects, exits 1 with a fixed message that never holds
// the secret or the response body. An existing bucket is success.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// variables are the required inputs, in the order they are checked.
var variables = []string{"ENSURE_BUCKET_ENDPOINT", "ENSURE_BUCKET_NAME", "ENSURE_BUCKET_ACCESS_KEY", "ENSURE_BUCKET_SECRET_KEY"}

func main() {
	os.Exit(run(os.Getenv, os.Stderr))
}

func run(getenv func(string) string, stderr io.Writer) int {
	values := map[string]string{}
	for _, name := range variables {
		value := getenv(name)
		if strings.TrimSpace(value) == "" {
			fmt.Fprintf(stderr, "ensurebucket: %s is required\n", name)
			return 2
		}
		values[name] = value
	}
	store, err := object.NewWithConfig(object.Config{
		Endpoint:  values["ENSURE_BUCKET_ENDPOINT"],
		Bucket:    values["ENSURE_BUCKET_NAME"],
		AccessKey: values["ENSURE_BUCKET_ACCESS_KEY"],
		SecretKey: values["ENSURE_BUCKET_SECRET_KEY"],
	})
	if err != nil {
		fmt.Fprintln(stderr, "ensurebucket: the object store configuration was refused")
		return 1
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		fmt.Fprintln(stderr, "ensurebucket: the object store did not create or confirm the bucket")
		return 1
	}
	fmt.Fprintf(stderr, "ensurebucket: bucket %s is present\n", values["ENSURE_BUCKET_NAME"])
	return 0
}
