package edition

// DevKeyRefused is the reason a release build (DevLicenceBuild false) logs when the development key is configured.
const DevKeyRefused = "development licences are not accepted by this build"

// DevKeyAllowed is LoadOptions.AllowDevKey for a composing binary: a development build, and the binary's raw
// environment setting exactly local or ci (unset does not count). Both must hold.
func DevKeyAllowed(environment string) bool {
	return DevLicenceBuild && (environment == "local" || environment == "ci")
}
