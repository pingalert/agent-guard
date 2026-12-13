package contextfw

// Install registers the hook implementations: the shared-detector injection scanner
// and the shared taint stamper. It leaves the DestinationGuard at its
// deny-closed default; registers the IFC guard. The context-fw workload
// (the cmd/control-api binary run with --mode=context-fw) calls Install at boot when
// agp.context is on; wiring that mode into cmd/control-api is outside this change's
// boundary.
func Install() error {
	if err := RegisterInjectionScanner(NewSharedScanner()); err != nil {
		return err
	}
	return RegisterTaintStamper(sharedStamper{})
}
