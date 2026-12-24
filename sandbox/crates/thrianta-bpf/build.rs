//! Compiles the BPF programs. Only the object file is built: generated
//! skeletons contain `unsafe`, which SEC-01 allows only in thrianta-sys.

use std::{env, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=bpf");
    let Some(out) = env::var_os("OUT_DIR") else {
        eprintln!("OUT_DIR is not set");
        return ExitCode::FAILURE;
    };
    for name in ["observe", "probe"] {
        let result = libbpf_cargo::SkeletonBuilder::new()
            .source(format!("bpf/{name}.bpf.c"))
            .obj(PathBuf::from(&out).join(format!("{name}.bpf.o")))
            // BPF-02; libbpf-cargo adds -O2 -g itself.
            .clang_args(["-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"])
            .build();
        if let Err(e) = result {
            eprintln!("{name}: {e:#}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
