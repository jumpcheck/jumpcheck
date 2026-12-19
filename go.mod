module github.com/jumpcheck/jumpcheck

go 1.27

require (
	github.com/pelletier/go-toml/v2 v2.4.3
	golang.org/x/crypto v0.60.0
	golang.org/x/mod v0.44.0
	golang.org/x/sys v0.50.0
)

replace golang.org/x/crypto => ./third_party/x-crypto
