//! Tells the programs whose machine's registers they read: `bpf_target_arch`,
//! from AYA_BPF_TARGET_ARCH, which the build of mlv-trace sets to the
//! architecture memlive is built for, as aya-ebpf's own build script reads it.
//! Built alone, the programs are for the machine that builds them.
fn main() {
    println!("cargo::rerun-if-env-changed=AYA_BPF_TARGET_ARCH");
    println!("cargo::rustc-check-cfg=cfg(bpf_target_arch, values(\"x86_64\", \"aarch64\"))");
    let arch = std::env::var("AYA_BPF_TARGET_ARCH").unwrap_or_else(|_| {
        let host = std::env::var("HOST").unwrap_or_default();
        host.split('-').next().unwrap_or_default().to_string()
    });
    println!("cargo::rustc-cfg=bpf_target_arch=\"{arch}\"");
}
