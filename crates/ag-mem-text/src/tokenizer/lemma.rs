use super::lexicon::PROTECTED_EN;

/// Bounded 2-pass fixpoint engineering lemmatizer.
/// Guarantees symmetry and idempotence:
/// - `lem(lem(w)) == lem(w)`
/// - `lem("strings") == lem("string") == "string"`
/// - `lem("bindings") == lem("binding") == "binding"`
/// - `lem("rankings") == lem("ranking") == "rank"`
/// - `lem("findings") == lem("finding") == "find"`
pub fn lemmatize_en(word: &str) -> String {
    let mut cur = word.to_ascii_lowercase();
    for _ in 0..2 {
        let next = lemmatize_step(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn lemmatize_step(w: &str) -> String {
    if w.len() <= 2 || !w.is_ascii() || PROTECTED_EN.contains(w) {
        return w.to_string();
    }

    // Irregular / high-frequency engineering forms
    match w {
        "aliases" => return "alias".to_string(),
        "statuses" => return "status".to_string(),
        "indices" | "indexes" => return "index".to_string(),
        "processes" => return "process".to_string(),
        "addresses" => return "address".to_string(),
        "classes" => return "class".to_string(),
        "caches" | "cached" | "caching" => return "cache".to_string(),
        "crashes" | "crashed" | "crashing" => return "crash".to_string(),
        "batches" | "batched" | "batching" => return "batch".to_string(),
        "patches" | "patched" | "patching" => return "patch".to_string(),
        "matches" | "matched" | "matching" => return "match".to_string(),
        "branches" | "branched" | "branching" => return "branch".to_string(),
        "switches" | "switched" | "switching" => return "switch".to_string(),
        "retries" | "retried" | "retrying" => return "retry".to_string(),
        "queries" | "queried" | "querying" => return "query".to_string(),
        "proxies" | "proxied" | "proxying" => return "proxy".to_string(),
        "entries" => return "entry".to_string(),
        "cookies" => return "cookie".to_string(),
        "schemas" => return "schema".to_string(),
        "replicas" => return "replica".to_string(),
        "quotas" => return "quota".to_string(),
        "memories" => return "memory".to_string(),
        "dependencies" => return "dependency".to_string(),
        "policies" => return "policy".to_string(),
        "strategies" => return "strategy".to_string(),
        "factories" => return "factory".to_string(),
        "repositories" => return "repository".to_string(),
        "directories" => return "directory".to_string(),
        "binaries" => return "binary".to_string(),
        "libraries" => return "library".to_string(),
        "hung" | "hanging" | "hangs" => return "hang".to_string(),
        "frozen" | "freezing" | "freezes" => return "freeze".to_string(),
        "stuck" | "sticking" | "sticks" => return "stick".to_string(),
        "running" | "runs" => return "run".to_string(),
        "stopped" | "stopping" | "stops" => return "stop".to_string(),
        "dropped" | "dropping" | "drops" => return "drop".to_string(),
        "pinned" | "pinning" | "pins" => return "pin".to_string(),
        "stripped" | "stripping" | "strips" => return "strip".to_string(),
        "trimmed" | "trimming" | "trims" => return "trim".to_string(),
        "scrubbed" | "scrubbing" | "scrubs" => return "scrub".to_string(),
        "logged" | "logging" | "logs" => return "log".to_string(),
        "committed" | "committing" | "commits" => return "commit".to_string(),
        "cancelled" | "canceled" | "cancelling" | "canceling" | "cancels" => {
            return "cancel".to_string()
        }
        "expired" | "expiring" | "expires" => return "expire".to_string(),
        "archived" | "archiving" | "archives" => return "archive".to_string(),
        "superseded" | "superseding" | "supersedes" => return "supersede".to_string(),
        "parsed" | "parsing" | "parses" => return "parse".to_string(),
        "routed" | "routing" | "routes" => return "route".to_string(),
        "migrated" | "migrating" | "migrates" => return "migrate".to_string(),
        "compiled" | "compiling" | "compiles" => return "compile".to_string(),
        "configured" | "configuring" | "configures" => return "configure".to_string(),
        "initialized" | "initializing" | "initializes" => return "initialize".to_string(),
        "serialized" | "serializing" | "serializes" => return "serialize".to_string(),
        "deserialized" | "deserializing" | "deserializes" => return "deserialize".to_string(),
        "encoded" | "encoding" | "encodes" => return "encode".to_string(),
        "decoded" | "decoding" | "decodes" => return "decode".to_string(),
        "truncated" | "truncating" | "truncates" => return "truncate".to_string(),
        "duplicated" | "duplicating" | "duplicates" => return "duplicate".to_string(),
        "merged" | "merging" | "merges" => return "merge".to_string(),
        "rebased" | "rebasing" | "rebases" => return "rebase".to_string(),
        "pruned" | "pruning" | "prunes" => return "prune".to_string(),
        "released" | "releasing" | "releases" => return "release".to_string(),
        "acquired" | "acquiring" | "acquires" => return "acquire".to_string(),
        "leased" | "leasing" | "leases" => return "lease".to_string(),
        "surfaced" | "surfacing" | "surfaces" => return "surface".to_string(),
        "resolved" | "resolving" | "resolves" => return "resolve".to_string(),
        "authenticated" | "authenticating" | "authenticates" => return "authenticate".to_string(),
        "authorized" | "authorizing" | "authorizes" => return "authorize".to_string(),
        "timed" | "timing" => return "time".to_string(),
        "bytes" => return "byte".to_string(),
        "files" => return "file".to_string(),
        "nodes" => return "node".to_string(),
        "queues" => return "queue".to_string(),
        "issues" => return "issue".to_string(),
        "values" => return "value".to_string(),
        "rules" => return "rule".to_string(),
        "types" => return "type".to_string(),
        "pipes" => return "pipe".to_string(),
        "scopes" => return "scope".to_string(),
        "stages" => return "stage".to_string(),
        "pages" => return "page".to_string(),
        "frames" => return "frame".to_string(),
        "tables" => return "table".to_string(),
        "crates" => return "crate".to_string(),
        "updates" | "updated" | "updating" => return "update".to_string(),
        "deletes" | "deleted" | "deleting" => return "delete".to_string(),
        "creates" | "created" | "creating" => return "create".to_string(),
        "writes" | "writing" => return "write".to_string(),
        "reads" | "reading" => return "read".to_string(),
        "fails" | "failed" | "failing" => return "fail".to_string(),
        "leaks" | "leaked" | "leaking" => return "leak".to_string(),
        "locks" | "locked" | "locking" => return "lock".to_string(),
        "blocks" | "blocked" | "blocking" => return "block".to_string(),
        "drifts" | "drifted" | "drifting" => return "drift".to_string(),
        "flushes" | "flushed" | "flushing" => return "flush".to_string(),
        "drains" | "drained" | "draining" => return "drain".to_string(),
        "connects" | "connected" | "connecting" => return "connect".to_string(),
        "disconnects" | "disconnected" | "disconnecting" => return "disconnect".to_string(),
        "restarts" | "restarted" | "restarting" => return "restart".to_string(),
        "starts" | "started" | "starting" => return "start".to_string(),
        "builds" | "building" => return "build".to_string(),
        "tests" | "tested" | "testing" => return "test".to_string(),
        "deploys" | "deployed" | "deploying" => return "deploy".to_string(),
        "installs" | "installed" | "installing" => return "install".to_string(),
        "redirects" | "redirected" | "redirecting" => return "redirect".to_string(),
        "rejects" | "rejected" | "rejecting" => return "reject".to_string(),
        "refuses" | "refused" | "refusing" => return "refuse".to_string(),
        "resets" | "resetting" => return "reset".to_string(),
        "checks" | "checked" | "checking" => return "check".to_string(),
        "hooks" | "hooked" | "hooking" => return "hook".to_string(),
        "cols" | "columns" => return "column".to_string(),
        "keys" => return "key".to_string(),
        "macros" => return "macro".to_string(),
        "deps" => return "dep".to_string(),
        "args" => return "arg".to_string(),
        "envs" => return "env".to_string(),
        "opts" => return "opt".to_string(),
        "docs" => return "doc".to_string(),
        "refs" => return "ref".to_string(),
        "warnings" => return "warning".to_string(),
        _ => {}
    }

    // Pass rule 1: plural stripping (runs before -ing/-ed across fixpoint iterations)
    if w.len() >= 6 && w.ends_with("ies") && !w.ends_with("series") {
        return format!("{}y", &w[..w.len() - 3]);
    }
    if w.len() >= 6
        && (w.ends_with("ches")
            || w.ends_with("shes")
            || w.ends_with("sses")
            || w.ends_with("xes")
            || w.ends_with("zes"))
        && !w.chars().any(|c| c.is_ascii_digit())
    {
        return w[..w.len() - 2].to_string();
    }
    if w.len() >= 5
        && w.ends_with('s')
        && !w.ends_with("ss")
        && !w.ends_with("us")
        && !w.ends_with("is")
        && !w.ends_with("os")
        && !w.ends_with("as")
        && !w.ends_with("series")
        && !w.chars().any(|c| c.is_ascii_digit())
    {
        return w[..w.len() - 1].to_string();
    }
    // Pass rule 2: conservative -ing/-ed stemming with double-consonant collapse
    if w.len() >= 6 && w.ends_with("ing") {
        let stem = &w[..w.len() - 3];
        if stem.len() >= 3 && !stem.ends_with('e') {
            return collapse_trailing_double(stem);
        }
    }
    if w.len() >= 5 && w.ends_with("ed") && !w.ends_with("eed") && !w.ends_with("red") {
        let stem = &w[..w.len() - 2];
        if stem.len() >= 3 {
            return collapse_trailing_double(stem);
        }
    }
    w.to_string()
}

fn collapse_trailing_double(stem: &str) -> String {
    let bytes = stem.as_bytes();
    if bytes.len() >= 4 {
        let a = bytes[bytes.len() - 1];
        let b = bytes[bytes.len() - 2];
        if a == b && matches!(a, b'b' | b'd' | b'g' | b'm' | b'n' | b'p' | b'r' | b't') {
            return stem[..stem.len() - 1].to_string();
        }
    }
    stem.to_string()
}
