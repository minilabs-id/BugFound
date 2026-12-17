use std::{env, path::PathBuf, process::Command};

/// Run the frontend production build without assuming a global `pnpm`.
///
/// The repository pins pnpm through Corepack, so `pnpm` is frequently absent
/// from PATH even though the project builds fine. Prefer the local Vite binary
/// (deterministic, no network), then pnpm, then `corepack pnpm`.
fn build_frontend(manifest_dir: &PathBuf, frontend_dir: &PathBuf) -> Result<(), String> {
    let vite_js = frontend_dir
        .join("node_modules")
        .join("vite")
        .join("bin")
        .join("vite.js");
    if vite_js.is_file() {
        let status = Command::new("node")
            .arg(&vite_js)
            .arg("build")
            .arg(frontend_dir)
            .current_dir(frontend_dir)
            .status();
        match status {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => return Err(format!("local vite build exited with {status}")),
            Err(err) => {
                return Err(format!(
                    "could not start node for the local vite build: {err}"
                ))
            }
        }
    }

    let frontend_arg = frontend_dir.to_string_lossy().into_owned();
    for (program, prefix) in [("pnpm", &[][..]), ("corepack", &["pnpm"][..])] {
        let mut command = Command::new(program);
        command
            .args(prefix)
            .args(["--dir", frontend_arg.as_str(), "build"])
            .current_dir(manifest_dir);
        match command.status() {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => return Err(format!("`{program} ... build` exited with {status}")),
            Err(_) => continue,
        }
    }

    Err("no frontend build tool found (node/vite, pnpm, or corepack)".to_string())
}

fn main() {
    // Cargo sets this for build scripts; resolve all paths from the crate
    // manifest so this behaves the same on Windows and Unix-like runners.
    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"),
    );
    let frontend_dir = manifest_dir.join("..").join("..").join("frontend");
    let dist_index = frontend_dir.join("dist").join("index.html");

    println!("cargo:rerun-if-env-changed=BUGFOUND_SKIP_FRONTEND_BUILD");
    // Watch the frontend inputs so a local `cargo build` never embeds a stale
    // bundle. `dist` is deliberately excluded: the build writes it, and
    // watching it would retrigger the script forever.
    for path in [
        frontend_dir.join("src"),
        frontend_dir.join("public"),
        frontend_dir.join("index.html"),
        frontend_dir.join("vite.config.ts"),
        frontend_dir.join("package.json"),
        frontend_dir.join("tsconfig.json"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    // Only production (`custom-protocol`) builds embed the frontend; dev
    // builds keep pointing the webview at the Vite dev server.
    let custom_protocol = env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_some();
    if custom_protocol {
        let dist_present = dist_index.is_file();
        let skip_requested = env::var_os("BUGFOUND_SKIP_FRONTEND_BUILD").is_some();

        if !skip_requested {
            match build_frontend(&manifest_dir, &frontend_dir) {
                Ok(()) => {}
                Err(error) => {
                    if dist_present {
                        // Keep an existing bundle usable instead of failing a
                        // build that only wanted to refresh it.
                        println!(
                            "cargo:warning=frontend rebuild skipped ({error}); using the existing frontend/dist"
                        );
                    } else {
                        panic!(
                            "frontend/dist/index.html is missing and the frontend build failed: {error}"
                        );
                    }
                }
            }
        }
    }

    if !dist_index.is_file() {
        let is_release = env::var("PROFILE").map(|p| p == "release").unwrap_or(false);
        if is_release && custom_protocol {
            // A release bundle without assets would ship an app that cannot
            // load its UI, so make this a hard error rather than a warning.
            panic!(
                "frontend/dist/index.html is missing after the frontend build; release bundles require it (run `pnpm --dir frontend build` or install pnpm)"
            );
        }
        println!(
            "cargo:warning=frontend/dist/index.html is missing; this build will not have embedded UI assets"
        );
    }

    tauri_build::build()
}
