package kill

import (
	"errors"
	"net/http"
	"strings"
	"sync"
)

// HTTP extension point (spec): later tasks attach routes to the kill mux without editing
// http.go — registers its ack/re-enable routes from
// internal/shared/kill/recovery.go through RegisterHTTP. Registration is process-wide and
// expected at boot, before NewHandler builds the mux.

type route struct {
	pattern string
	handler http.Handler
}

var httpRoutes = struct {
	sync.RWMutex
	routes []route
	seen   map[string]bool
}{seen: map[string]bool{}}

var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
}

// RegisterHTTP adds method+path to the kill mux. The path must live under /v1/kill, be a
// valid net/http pattern, and not collide with EngageRoute or an earlier registration.
func RegisterHTTP(method, path string, handler http.Handler) error {
	if handler == nil || !allowedMethods[method] {
		return errors.New("kill: RegisterHTTP needs a handler and GET/POST/PUT/PATCH/DELETE")
	}
	if path != "/v1/kill" && !strings.HasPrefix(path, "/v1/kill/") || strings.ContainsAny(path, " \t\r\n") {
		return errors.New("kill: RegisterHTTP paths must live under /v1/kill")
	}
	pattern := method + " " + path
	if pattern == EngageRoute {
		return errors.New("kill: " + EngageRoute + " is reserved")
	}
	if err := validPattern(pattern, handler); err != nil {
		return err
	}
	httpRoutes.Lock()
	defer httpRoutes.Unlock()
	if httpRoutes.seen[pattern] {
		return errors.New("kill: route already registered")
	}
	httpRoutes.seen[pattern] = true
	httpRoutes.routes = append(httpRoutes.routes, route{pattern: pattern, handler: handler})
	return nil
}

// validPattern rejects anything net/http.ServeMux would panic on.
func validPattern(pattern string, handler http.Handler) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("kill: invalid route pattern")
		}
	}()
	probe := http.NewServeMux()
	probe.Handle(EngageRoute, http.NotFoundHandler())
	probe.Handle(pattern, handler)
	return nil
}

func registeredRoutes() []route {
	httpRoutes.RLock()
	defer httpRoutes.RUnlock()
	return append([]route(nil), httpRoutes.routes...)
}

// resetHTTP clears registrations. Tests use it; production never unregisters.
func resetHTTP() {
	httpRoutes.Lock()
	defer httpRoutes.Unlock()
	httpRoutes.routes, httpRoutes.seen = nil, map[string]bool{}
}
