fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_local_stress_matrix)");
    let file = std::path::Path::new("../../tools/stress/stress_matrix.rs");
    // 缺少本地测试文件时监听最近的现有父目录，避免每次构建都被 Cargo 判为过期。
    let mut watched = file;
    while !watched.exists() {
        watched = watched.parent().expect("local test path has an existing ancestor");
    }
    println!("cargo:rerun-if-changed={}", watched.display());
    if file.is_file() {
        println!("cargo:rustc-cfg=has_local_stress_matrix");
    }
}
