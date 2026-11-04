use std::{env, fs, path::PathBuf, process::Command};

use anyhow::{Context, Result, bail};

fn main() -> Result<()> {
    println!("cargo:rerun-if-changed=../cpcs-analyzer-ebpf");
    println!("cargo:rerun-if-changed=../cpcs-analyzer-common");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let ebpf_dir = manifest_dir.join("../cpcs-analyzer-ebpf");
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let target_dir = out_dir.join("ebpf_target");
    fs::create_dir_all(&target_dir)?;

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .arg("build")
        .arg("--target")
        .arg("bpfel-unknown-none")
        .arg("-Z")
        .arg("build-std=core")
        .arg("--target-dir")
        .arg(&target_dir)
        // eBPF 程序固定用 release 编译，与宿主包的 profile 无关：
        // debug 版会为 panic 路径生成 `.text.unlikely` 节，aya 把该节的函数追加到
        // 程序尾部后，最后一条指令变成 call 而不是 exit，内核校验器会直接以
        // "last insn is not an exit or jmp" 拒绝加载整个程序。
        .arg("--release")
        .env_remove("RUSTUP_TOOLCHAIN");

    let status = cmd
        .status()
        .context("failed to spawn cargo for ebpf build")?;
    if !status.success() {
        bail!("ebpf build failed with status: {status}");
    }

    Ok(())
}
