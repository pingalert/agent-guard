package object

type ObjectRef struct {
	TenantID       string
	Bucket         string
	Key            string
	Version        string
	SHA256         string
	Size           int64
	Classification string
	Encryption     string
}

// ObjectStore stores tenant objects. Get reports the Classification Put recorded, or
// "" when the object carries none.
type ObjectStore interface {
	Put(ref ObjectRef, body []byte) error
	Get(tenantID, key string) (ObjectRef, []byte, error)
}
