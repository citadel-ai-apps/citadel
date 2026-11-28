// Package platformhook is the one pb_hooks file the platform puts into every
// tenant release: it keeps the control plane's own health probes out of the
// tenant's PocketBase request logs (see citadel_probe.pb.js).
//
// A leaf package so that both internal/hostfs, which writes it, and
// internal/pkgvalidate, which refuses packages that try to ship their own copy,
// can share one name.
package platformhook

import _ "embed"

// Name is the file name under pb_hooks/. The leading underscore keeps it out
// of the way of tenant hooks; PocketBase loads every *.pb.js in the directory.
const Name = "_citadel_probe.pb.js"

// RelPath is the file's path inside a release tree, slash-separated.
const RelPath = "pb_hooks/" + Name

// Source is the hook's content.
//
//go:embed citadel_probe.pb.js
var Source []byte
