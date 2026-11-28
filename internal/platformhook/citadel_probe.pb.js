// Platform-owned (Citadel). Written into every release by the control plane;
// a package that ships a file under this name is rejected at upload.
//
// The control plane probes every instance through the edge to know it is
// serving (design.md INV-4, §8.3). Logged, those probes once filled a small
// tenant's auxiliary.db until its sandbox thrashed the host's disk. This tells
// PocketBase not to log them, without touching the tenant's settings (INV-5).
//
// Only requests carrying the tenant's own secret probe key are affected, and
// only their SUCCESS line: a failed probe is still logged, and nobody without
// the key can use the header to keep their own requests out of the logs.
//
// PocketBase < 0.23 has no skipSuccessActivityLog, so the file does nothing
// there.
if (typeof $apis.skipSuccessActivityLog === "function") {
    routerUse((e) => {
        const key = $os.getenv("CITADEL_PROBE_KEY");
        if (key && e.request.header.get("X-Citadel-Probe") === key) {
            // apis.SkipSuccessActivityLog sets exactly this (bool) key.
            e.set("__skipSuccessActivityLogger", true);
        }
        return e.next();
    });
}
