//! Local release packaging only; never uploads or publishes artifacts.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let package = root.join("target/plugin-packages/bitwarden");
    let manifest: Value = serde_json::from_slice(&fs::read(package.join("turan-plugin.json"))?)?;
    let version = manifest["version"].as_str().ok_or("Missing version")?;
    let arch = std::env::consts::ARCH;
    if !matches!(arch, "aarch64" | "x86_64") {
        return Err("Unsupported release architecture".into());
    }
    let target = format!("{arch}-apple-darwin");
    let binary = fs::read(package.join("turan-bitwarden"))?;
    if binary.len() < 8 || binary[..4] != [0xcf, 0xfa, 0xed, 0xfe] {
        return Err("Expected a native 64-bit Mach-O executable".into());
    }
    let cpu = u32::from_le_bytes(binary[4..8].try_into()?);
    if cpu
        != if arch == "aarch64" {
            0x100000c
        } else {
            0x1000007
        }
    {
        return Err("Binary architecture mismatch".into());
    }
    let output = root.join("target/release-assets");
    fs::create_dir_all(&output)?;
    let name = format!("bitwarden-{version}-{target}.zip");
    let asset = output.join(&name);
    let mut zip = zip::ZipWriter::new(fs::File::create(&asset)?);
    for file in [
        "turan-bitwarden",
        "turan-plugin.json",
        "README.md",
        "LICENSE",
    ] {
        let path = package.join(file);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err("Package file must be regular".into());
        }
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(if file == "turan-bitwarden" {
                0o755
            } else {
                0o644
            });
        zip.start_file(file, options)?;
        zip.write_all(&fs::read(path)?)?;
    }
    zip.finish()?;
    let data = fs::read(asset)?;
    let metadata = json!({"schema_version":1,"manifest":manifest,"targets":{target:{"asset":name,"sha256":format!("{:x}",Sha256::digest(&data)),"size":data.len()}}});
    fs::write(
        output.join("turan-release.json"),
        format!("{}\n", serde_json::to_string_pretty(&metadata)?),
    )?;
    println!("Release assets: {}", output.display());
    Ok(())
}
