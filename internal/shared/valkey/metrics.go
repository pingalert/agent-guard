package valkey

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// stats counts over every client of the process; RegisterMetrics exposes them.
var stats struct {
	dialOK, dialError, tlsError, authError atomic.Int64
	ok, replyError, ioError, poolTimeout   atomic.Int64
	open                                   atomic.Int64
}

// RegisterMetrics registers the process's client metrics on reg (once per registry). The labels are closed sets;
// no address, key, tenant or argument becomes a label.
func RegisterMetrics(reg prometheus.Registerer) error {
	counter := func(name, help, result string, v *atomic.Int64) prometheus.Collector {
		return prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help, ConstLabels: prometheus.Labels{"result": result}},
			func() float64 { return float64(v.Load()) })
	}
	const dials = "valkey_client_connections_total"
	const dialsHelp = "Valkey connections opened, by result (ok, dial_error, tls_error, auth_error)."
	const commands = "valkey_client_commands_total"
	const commandsHelp = "Valkey commands, by result (ok, reply_error, io_error, pool_timeout)."
	collectors := []prometheus.Collector{
		counter(dials, dialsHelp, "ok", &stats.dialOK),
		counter(dials, dialsHelp, "dial_error", &stats.dialError),
		counter(dials, dialsHelp, "tls_error", &stats.tlsError),
		counter(dials, dialsHelp, "auth_error", &stats.authError),
		counter(commands, commandsHelp, "ok", &stats.ok),
		counter(commands, commandsHelp, "reply_error", &stats.replyError),
		counter(commands, commandsHelp, "io_error", &stats.ioError),
		counter(commands, commandsHelp, "pool_timeout", &stats.poolTimeout),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "valkey_client_connections_open", Help: "Valkey connections open (idle or in use)."},
			func() float64 { return float64(stats.open.Load()) }),
	}
	for _, c := range collectors {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}
