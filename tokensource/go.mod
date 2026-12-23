module github.com/catalystcommunity/linkchain/tokensource

go 1.27.0

require (
	github.com/catalystcommunity/linkchain v0.0.0-20261215225709-0e428d1df678
	github.com/catalystcommunity/linkchain/verify v0.0.0-20261215225709-0e428d1df678
)

require (
	github.com/catalystcommunity/csilgen/transports/go v0.0.0-20260926220402-baec1dad191c // indirect
	github.com/catalystcommunity/linkkeys/sdks/regular-rp/go v0.0.0-20261222011202-bd13c3ae7c0f // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.11.0 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)

// Inside the repository, the root module (package api) and the verify
// module (in the tests) come from their local paths. A module outside the
// repository ignores replace and uses the published pseudo-versions that
// the require lines name (README, "Client modules").
replace (
	github.com/catalystcommunity/linkchain => ../
	github.com/catalystcommunity/linkchain/verify => ../verify
)
