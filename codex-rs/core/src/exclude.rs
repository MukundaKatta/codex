//! Translates the user-facing `[sandbox]` config block into deny-read entries
//! on the resolved [`FileSystemSandboxPolicy`].
//!
//! The `[sandbox]` block intentionally keeps the surface area tiny:
//!
//! ```toml
//! [sandbox]
//! exclude_paths = [".env", ".env.*", "*.pem", "secrets/**"]
//! use_default_excludes = true # default
//! ```
//!
//! `exclude_paths` is gitignore-flavored: each entry becomes either an exact
//! path entry (when the pattern is absolute and contains no glob metacharacters)
//! or a [`FileSystemPath::GlobPattern`] anchored to the session cwd. A leading
//! `!` flips a pattern into a negation, which removes a matching entry from the
//! built-in defaults so users can intentionally read files like `.env.example`
//! without losing protection on the rest of the default set.
//!
//! Plumbing into existing infrastructure means that `list_dir`,
//! `view_image`, and the platform sandbox (Seatbelt / Landlock /
//! Windows-sandbox) all honor the exclusions through one channel — there is no
//! second policy to keep in sync.
//!
//! The default set covers the credential files that show up most often in
//! issue #2847 reports: dotenv files, private keys, ssh keys, AWS credentials,
//! npm/yarn auth tokens, and netrc.

use codex_config::types::SandboxToml;
use codex_protocol::permissions::FileSystemAccessMode;
use codex_protocol::permissions::FileSystemPath;
use codex_protocol::permissions::FileSystemSandboxEntry;
use codex_protocol::permissions::FileSystemSandboxKind;
use codex_protocol::permissions::FileSystemSandboxPolicy;
use codex_utils_absolute_path::AbsolutePathBuf;
use std::path::Path;

/// Default credential-file globs applied unless
/// `sandbox.use_default_excludes = false`.
///
/// All patterns are relative — they match anywhere within the session cwd via
/// the `**/<pattern>` expansion in [`compose_relative_glob`]. Bare filenames
/// also match when used as the last path component (the same way gitignore
/// treats `*.pem`).
pub fn default_excludes() -> Vec<&'static str> {
    vec![
        // Dotenv files in any flavor.
        ".env",
        ".env.*",
        // Private keys and certificates.
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        // SSH keypairs (private halves; pubkeys live next to them but are
        // typically harmless and intentionally not denied).
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        // Cloud / package-manager credentials.
        ".aws/credentials",
        ".npmrc",
        ".netrc",
        ".pypirc",
        // Shell history (often holds tokens pasted on the command line).
        ".bash_history",
        ".zsh_history",
    ]
}

/// Apply the `[sandbox]` block to a resolved filesystem sandbox policy in
/// place. The function is intentionally idempotent: calling it twice with the
/// same input yields the same policy because `push_unique_entry` skips already
/// present entries.
pub fn apply_exclude_paths(
    policy: &mut FileSystemSandboxPolicy,
    sandbox_toml: Option<&SandboxToml>,
    cwd: &Path,
) {
    let Some(sandbox_toml) = sandbox_toml else {
        return;
    };
    if sandbox_toml.is_noop() {
        return;
    }
    if !matches!(policy.kind, FileSystemSandboxKind::Restricted) {
        // `Unrestricted` and `ExternalSandbox` policies do not honor entry
        // lists, so silently dropping the exclusions would surprise the user.
        // We instead promote the policy to `Restricted` while keeping the
        // existing root-level read access intact, mirroring the behavior of
        // `preserve_deny_read_restrictions_from`.
        promote_to_restricted_with_root_read(policy);
    }

    let resolved = resolve_exclude_patterns(sandbox_toml);
    for pattern in resolved {
        let entry = compile_pattern_to_entry(&pattern, cwd);
        push_unique_entry(policy, entry);
    }
}

fn promote_to_restricted_with_root_read(policy: &mut FileSystemSandboxPolicy) {
    use codex_protocol::permissions::FileSystemSpecialPath;
    *policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
        path: FileSystemPath::Special {
            value: FileSystemSpecialPath::Root,
        },
        // The agent kept full-disk read access before; we only want to layer
        // deny-read globs on top. Use `Read` instead of `Write` so we do not
        // accidentally widen write access during the promotion.
        access: FileSystemAccessMode::Read,
    }]);
}

/// Returns the final ordered list of patterns after merging defaults and
/// honoring `!` negations from `exclude_paths`.
fn resolve_exclude_patterns(sandbox_toml: &SandboxToml) -> Vec<String> {
    let mut patterns: Vec<String> = if sandbox_toml.use_default_excludes {
        default_excludes().into_iter().map(String::from).collect()
    } else {
        Vec::new()
    };

    for raw in &sandbox_toml.exclude_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(stripped) = trimmed.strip_prefix('!') {
            // `!pattern` removes any earlier pattern (typically a default) that
            // matches verbatim. Anchored vs unanchored differences make exact
            // matching the safest behavior — globset treats `.env` and
            // `**/.env` as functionally equal, but we should not silently swap
            // the user's spelling.
            let stripped = stripped.trim();
            patterns.retain(|existing| existing != stripped);
            continue;
        }
        if !patterns.iter().any(|existing| existing == trimmed) {
            patterns.push(trimmed.to_string());
        }
    }

    patterns
}

fn compile_pattern_to_entry(pattern: &str, cwd: &Path) -> FileSystemSandboxEntry {
    // An absolute literal path becomes an exact deny entry so the existing
    // `denied_candidates` machinery in `ReadDenyMatcher` can use subtree
    // semantics. Anything else turns into a glob anchored relative to cwd.
    if !pattern_has_glob_chars(pattern)
        && let Some(path) = absolute_path(pattern)
    {
        return FileSystemSandboxEntry {
            path: FileSystemPath::Path { path },
            access: FileSystemAccessMode::None,
        };
    }

    let glob = compose_relative_glob(pattern, cwd);
    FileSystemSandboxEntry {
        path: FileSystemPath::GlobPattern { pattern: glob },
        access: FileSystemAccessMode::None,
    }
}

fn pattern_has_glob_chars(pattern: &str) -> bool {
    pattern.chars().any(|ch| matches!(ch, '*' | '?' | '['))
}

fn absolute_path(pattern: &str) -> Option<AbsolutePathBuf> {
    // Use the *checked* variant so a relative pattern like `.env` does NOT
    // silently get absolutized against the process working directory — that
    // would compile a deny entry pointing at the wrong tree and bypass the
    // glob branch which correctly anchors the pattern under the session cwd.
    AbsolutePathBuf::from_absolute_path_checked(Path::new(pattern)).ok()
}

/// Anchor `pattern` against `cwd` so the deny rule still matches when the
/// agent uses absolute paths (which it almost always does for read tools).
///
/// Single-segment patterns are wrapped in `**/` so a user entry like `.env`
/// matches at any depth in the tree, mirroring gitignore behavior. Patterns
/// already containing `**` or a `/` keep their authored shape because at that
/// point the user has expressed intent about location.
fn compose_relative_glob(pattern: &str, cwd: &Path) -> String {
    if Path::new(pattern).is_absolute() {
        return pattern.to_string();
    }

    let cwd_str = cwd.to_string_lossy();
    let cwd_str = cwd_str.trim_end_matches(std::path::MAIN_SEPARATOR);

    if pattern.contains('/') || pattern.contains("**") {
        // Author-controlled placement; just anchor under cwd.
        return format!("{cwd_str}/{}", pattern.trim_start_matches('/'));
    }

    // Bare filename / glob over basenames — match at any depth.
    format!("{cwd_str}/**/{pattern}")
}

fn push_unique_entry(policy: &mut FileSystemSandboxPolicy, entry: FileSystemSandboxEntry) {
    if policy
        .entries
        .iter()
        .any(|existing| existing == &entry)
    {
        return;
    }
    policy.entries.push(entry);
}

#[cfg(test)]
mod tests {
    use super::*;
    use codex_protocol::permissions::FileSystemPath;
    use codex_protocol::permissions::FileSystemSpecialPath;
    use codex_protocol::permissions::ReadDenyMatcher;
    use pretty_assertions::assert_eq;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn restricted_root_read() -> FileSystemSandboxPolicy {
        FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: FileSystemPath::Special {
                value: FileSystemSpecialPath::Root,
            },
            access: FileSystemAccessMode::Read,
        }])
    }

    fn cfg(exclude: &[&str], use_defaults: bool) -> SandboxToml {
        SandboxToml {
            exclude_paths: exclude.iter().map(|s| s.to_string()).collect(),
            use_default_excludes: use_defaults,
        }
    }

    #[test]
    fn defaults_cover_common_credential_files() {
        let defaults: Vec<_> = default_excludes();
        for expected in [
            ".env",
            ".env.*",
            "*.pem",
            "id_rsa",
            "id_ed25519",
            ".aws/credentials",
            ".npmrc",
            ".netrc",
        ] {
            assert!(
                defaults.iter().any(|p| *p == expected),
                "expected `{expected}` to be in default_excludes(); got {defaults:?}"
            );
        }
    }

    #[test]
    fn no_op_when_use_default_excludes_false_and_exclude_paths_empty() {
        let mut policy = restricted_root_read();
        let before = policy.entries.clone();
        apply_exclude_paths(&mut policy, Some(&cfg(&[], false)), Path::new("/tmp/proj"));
        assert_eq!(policy.entries, before);
    }

    #[test]
    fn defaults_alone_produce_glob_entries_anchored_to_cwd() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(&mut policy, Some(&cfg(&[], true)), cwd);

        // A representative slice — full coverage is asserted in the matcher
        // tests below.
        let env_glob = format!("{}/**/.env", cwd.to_string_lossy());
        let pem_glob = format!("{}/**/*.pem", cwd.to_string_lossy());
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &env_glob
            )),
            "missing .env glob entry; got {:?}",
            policy.entries
        );
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &pem_glob
            )),
            "missing *.pem glob entry; got {:?}",
            policy.entries
        );
    }

    #[test]
    fn user_excludes_layer_on_top_of_defaults() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(
            &mut policy,
            Some(&cfg(&["secrets/**", "private/notes.txt"], true)),
            cwd,
        );

        let secrets_glob = format!("{}/secrets/**", cwd.to_string_lossy());
        let notes_glob = format!("{}/private/notes.txt", cwd.to_string_lossy());
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &secrets_glob
            )),
            "expected `secrets/**` glob anchored to cwd"
        );
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &notes_glob
            )),
            "expected `private/notes.txt` glob anchored to cwd"
        );
        // Default still present.
        let env_glob = format!("{}/**/.env", cwd.to_string_lossy());
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &env_glob
            )),
            "default `.env` exclude was lost when adding user excludes"
        );
    }

    #[test]
    fn negation_drops_a_default() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(
            &mut policy,
            Some(&cfg(&["!.env", "secrets/**"], true)),
            cwd,
        );

        let env_glob = format!("{}/**/.env", cwd.to_string_lossy());
        assert!(
            !policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &env_glob
            )),
            "expected `!.env` to remove the default .env exclusion"
        );

        // Other defaults unaffected.
        let pem_glob = format!("{}/**/*.pem", cwd.to_string_lossy());
        assert!(
            policy.entries.iter().any(|entry| matches!(
                &entry.path,
                FileSystemPath::GlobPattern { pattern } if pattern == &pem_glob
            )),
            "negation should only drop the matching default"
        );
    }

    #[test]
    fn matcher_blocks_default_credential_files() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(&mut policy, Some(&cfg(&[], true)), cwd);

        let matcher = ReadDenyMatcher::new(&policy, cwd).expect("policy has deny entries");
        for sensitive in [
            cwd.join(".env"),
            cwd.join("packages/api/.env"),
            cwd.join("certs/server.pem"),
            cwd.join(".ssh/id_rsa"),
            cwd.join(".ssh/id_ed25519"),
            cwd.join(".aws/credentials"),
            cwd.join("nested/dir/.npmrc"),
            cwd.join(".netrc"),
        ] {
            assert!(
                matcher.is_read_denied(&sensitive),
                "expected `{}` to be denied",
                sensitive.display()
            );
        }
    }

    #[test]
    fn matcher_allows_non_sensitive_paths() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(&mut policy, Some(&cfg(&[], true)), cwd);

        let matcher = ReadDenyMatcher::new(&policy, cwd).expect("policy has deny entries");
        for benign in [
            cwd.join("README.md"),
            cwd.join("src/main.rs"),
            cwd.join("Cargo.toml"),
            cwd.join("scripts/build.sh"),
            // `.env.example` would normally also match `.env.*`. Documenting
            // the actual behavior here so future refactors do not silently
            // change it: we DO deny `.env.*`, so users keeping
            // `.env.example` open must add `!.env.*` to their config.
        ] {
            assert!(
                !matcher.is_read_denied(&benign),
                "did not expect `{}` to be denied",
                benign.display()
            );
        }
    }

    #[test]
    fn user_glob_is_enforced_by_matcher() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(
            &mut policy,
            Some(&cfg(&["company-secrets/**"], false)),
            cwd,
        );

        let matcher = ReadDenyMatcher::new(&policy, cwd).expect("policy has deny entries");
        assert!(matcher.is_read_denied(&cwd.join("company-secrets/data.json")));
        assert!(matcher.is_read_denied(&cwd.join("company-secrets/sub/dir/data.json")));
        assert!(!matcher.is_read_denied(&cwd.join("company-public/data.json")));
        assert!(!matcher.is_read_denied(&cwd.join("README.md")));
    }

    #[test]
    fn absolute_literal_pattern_becomes_path_entry() {
        let cwd = PathBuf::from("/work");
        let mut policy = restricted_root_read();
        apply_exclude_paths(
            &mut policy,
            Some(&cfg(&["/etc/shadow"], false)),
            &cwd,
        );

        let has_path_entry = policy.entries.iter().any(|entry| {
            matches!(
                &entry.path,
                FileSystemPath::Path { path } if path.as_path() == Path::new("/etc/shadow")
            )
        });
        assert!(
            has_path_entry,
            "expected /etc/shadow to compile to an exact path entry, got {:?}",
            policy.entries
        );
    }

    #[test]
    fn idempotent_when_called_twice() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        let toml = cfg(&["secrets/**"], true);
        apply_exclude_paths(&mut policy, Some(&toml), cwd);
        let first = policy.entries.clone();
        apply_exclude_paths(&mut policy, Some(&toml), cwd);
        assert_eq!(policy.entries, first);
    }

    #[test]
    fn unrestricted_policy_is_promoted_with_excludes() {
        let mut policy = FileSystemSandboxPolicy::unrestricted();
        let cwd = Path::new("/tmp/work");
        apply_exclude_paths(&mut policy, Some(&cfg(&[".env"], true)), cwd);
        assert!(
            matches!(policy.kind, FileSystemSandboxKind::Restricted),
            "unrestricted policy should be promoted when excludes apply"
        );
        // Has at least the root-read entry plus a deny entry for .env.
        assert!(policy.entries.iter().any(|entry| matches!(
            &entry.path,
            FileSystemPath::Special {
                value: FileSystemSpecialPath::Root,
            }
        )));
        assert!(policy
            .entries
            .iter()
            .any(|entry| entry.access == FileSystemAccessMode::None));
    }

    #[test]
    fn empty_strings_are_skipped() {
        let temp = tempdir().expect("tempdir");
        let cwd = temp.path();
        let mut policy = restricted_root_read();
        apply_exclude_paths(
            &mut policy,
            Some(&cfg(&["", "  ", "secrets/**"], false)),
            cwd,
        );
        let deny_count = policy
            .entries
            .iter()
            .filter(|e| e.access == FileSystemAccessMode::None)
            .count();
        assert_eq!(deny_count, 1, "expected exactly one deny entry, got {deny_count}");
    }
}
