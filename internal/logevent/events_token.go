package logevent

// TokenExtract is emitted when a token is extracted from the request (Debug).
var TokenExtract = newEvent("token.extract")

// TokenValidated is emitted once a token passes verification (Debug).
var TokenValidated = newEvent("token.validated")

// TokenClaims is emitted with the token's parsed claims (Debug).
var TokenClaims = newEvent("token.claims")

// TokenReplayDetected is emitted when jti_replay_protection denies a second use of an issuer+jti (Warn).
var TokenReplayDetected = newEvent("token.replay.detected")

// TokenReplayCheckFailure is emitted when the jti replay store cannot be written, denying the request (Error).
var TokenReplayCheckFailure = newEvent("token.replay_check.failure")
