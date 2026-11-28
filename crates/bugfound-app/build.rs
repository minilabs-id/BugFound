use std::{env, path::PathBuf, process::Command};

fn main() {
    // Cargo sets this for build scripts; resolve all paths from the crate
    // manifest so this behaves the same on Windows and Unix-like runners.
    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"),
    );
    let frontend_dir = manifest_dir.join("..").join("..").join("frontend");
    let dist_index = frontend_dir.join("dist").join("index.html");

    println!("cargo:rerun-if-env-changed=BUGFOUND_SKIP_FRONTEND_BUILD");
    println!(
        "cargo:rerun-if-changed={}",
        frontend_dir.join("index.html").display()
    );

    // Only production (`custom-protocol`) builds embed the frontend; dev
    // builds keep pointing the webview at the Vite dev server.
    let custom_protocol = env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_some();
    if custom_protocol {
        let dist_present = dist_index.is_file();
        let skip_requested = env::var_os("BUGFOUND_SKIP_FRONTEND_BUILD").is_some();

        if !dist_present || !skip_requested {
            let frontend_arg = frontend_dir.to_string_lossy().into_owned();
            let result = Command::new("pnpm")
                .args(["--dir", frontend_arg.as_str(), "build"])
                .current_dir(&manifest_dir)
                .status();

            match result {
                Ok(status) if status.success() => {}
                Ok(status) => println!(
                    "cargo:warning=frontend build (`pnpm --dir {} build`) exited with {status}; continuing with the existing dist",
                    frontend_dir.display()
                ),
                Err(err) => println!(
                    "cargo:warning=could not start pnpm for `{}`: {err}; continuing with the existing dist",
                    frontend_dir.display()
                ),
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
