package logevent

// ConfigReloadSuccess is emitted when a remote config reload succeeds (Info).
var ConfigReloadSuccess = newEvent("config.reload.success")

// ConfigReloadFailure is emitted when a remote config reload fails (Error).
var ConfigReloadFailure = newEvent("config.reload.failure")

// ConfigHotReloadEnabled is emitted once hot-reload is armed at startup
// (Info).
var ConfigHotReloadEnabled = newEvent("config.hot_reload.enabled")

// ConfigFragmentsMerged is emitted when config fragments are merged into the
// base config (Info).
var ConfigFragmentsMerged = newEvent("config.fragments.merged")

// ConfigFragmentsSoftCap is emitted when the fragment count hits its soft
// cap (Warn).
var ConfigFragmentsSoftCap = newEvent("config.fragments.soft_cap")

// ConfigEnvInvalid is emitted when an environment variable override fails to
// parse (Warn).
var ConfigEnvInvalid = newEvent("config.env.invalid")

// ConfigWarning is emitted for a Validate() warning; attr warning carries its
// stable snake_case code (Warn).
var ConfigWarning = newEvent("config.warning")

// ConfigJWTValidationDelegated is emitted when jwt_validation.mode delegates
// token verification upstream (Warn).
var ConfigJWTValidationDelegated = newEvent("config.jwt_validation.delegated")

// ConfigJWTValidationReloadIgnored is emitted when a reload sets a jwt_validation.mode other than the frozen cold-start one (Warn).
var ConfigJWTValidationReloadIgnored = newEvent("config.jwt_validation.reload_ignored")

// ConfigIdPReloadIgnored is emitted by each reload that rebuilds the config while its idp settings differ from the frozen cold-start ones, including an added block (Warn).
var ConfigIdPReloadIgnored = newEvent("config.idp.reload_ignored")

// ConfigIdPEnabledChanged is emitted when a reload flips the live idp.enabled kill switch of a built IdP, counting a missing idp block as disabled (Warn).
var ConfigIdPEnabledChanged = newEvent("config.idp.enabled_changed")

// ConfigIdPOnlyChanged is emitted when a reload flips idp.only (Warn).
var ConfigIdPOnlyChanged = newEvent("config.idp.only_changed")

// ConfigIdPIssuerCollision is emitted when a reload's inbound issuers conflict with the frozen IdP config (Error).
var ConfigIdPIssuerCollision = newEvent("config.idp.issuer_collision")

// ConfigMappingsStale is emitted when role mappings are older than mappings_max_stale and requests are refused (Error).
var ConfigMappingsStale = newEvent("config.mappings_stale")

// ConfigS3OwnerUnpinned is emitted once at startup when the S3 config overlay is read without ExpectedBucketOwner (Warn).
var ConfigS3OwnerUnpinned = newEvent("config.s3_owner_unpinned")

// ConfigLoadWaiting is emitted once when the startup config load is still waiting on its sources (Info).
var ConfigLoadWaiting = newEvent("config.load.waiting")

// ConfigValidated is emitted by the validate command when the merged config is valid (Info).
var ConfigValidated = newEvent("config.validated")
