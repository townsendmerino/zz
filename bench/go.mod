module github.com/townsendmerino/zz/bench

go 1.27.5

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/flanglet/kanzi-go/v2 v2.6.0
	github.com/klauspost/compress v1.21.0
	github.com/klauspost/pgzip v1.3.1
	github.com/minio/minlz v1.3.3
	github.com/pierrec/lz4/v4 v4.2.0
	github.com/townsendmerino/zz v0.1.0
)

require (
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/zeebo/xxh3 v1.1.1-0.20261202184556-c6fdb4dbc380 // indirect
	golang.org/x/sys v0.44.0 // indirect
)

replace github.com/townsendmerino/zz => ..
