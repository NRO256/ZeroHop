use std::path::PathBuf;

fn push_res_entry(out: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    let data_size = data.len() as u32;
    let header_size: u32 = 32;
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_type.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&0x1030u16.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&0x0000u16.to_le_bytes()); // LanguageId (neutral)
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn compile_ico_to_res(ico_bytes: &[u8]) -> Option<Vec<u8>> {
    if ico_bytes.len() < 6 {
        return None;
    }
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    if count == 0 || ico_bytes.len() < 6 + count * 16 {
        return None;
    }

    let mut res = Vec::with_capacity(ico_bytes.len() + 256);
    // Win32 .res 先頭ダミーヘッダ (32 bytes)
    let dummy_header: [u8; 32] = [
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    res.extend_from_slice(&dummy_header);

    let mut grp = Vec::with_capacity(6 + count * 14);
    grp.extend_from_slice(&ico_bytes[0..6]);

    for i in 0..count {
        let dir_off = 6 + i * 16;
        let bytes_in_res = u32::from_le_bytes([
            ico_bytes[dir_off + 8],
            ico_bytes[dir_off + 9],
            ico_bytes[dir_off + 10],
            ico_bytes[dir_off + 11],
        ]) as usize;
        let img_off = u32::from_le_bytes([
            ico_bytes[dir_off + 12],
            ico_bytes[dir_off + 13],
            ico_bytes[dir_off + 14],
            ico_bytes[dir_off + 15],
        ]) as usize;
        let end = img_off.checked_add(bytes_in_res)?;
        if end > ico_bytes.len() {
            return None;
        }
        let icon_id = (i + 1) as u16;
        // RT_ICON = 3
        push_res_entry(&mut res, 3, icon_id, &ico_bytes[img_off..end]);
        grp.extend_from_slice(&ico_bytes[dir_off..dir_off + 12]);
        grp.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, ID = 1
    push_res_entry(&mut res, 14, 1, &grp);
    Some(res)
}

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
        let base = PathBuf::from(&manifest_dir);
        let manifest_path = base.join("app.manifest");
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest_path.display()
        );

        let ico_path = base.join("assets").join("zerohop.ico");
        println!("cargo:rerun-if-changed={}", ico_path.display());
        if let Ok(ico_bytes) = std::fs::read(&ico_path)
            && let Some(res_bytes) = compile_ico_to_res(&ico_bytes)
            && let Ok(out_dir) = std::env::var("OUT_DIR")
        {
            let res_path = PathBuf::from(out_dir).join("zerohop_icon.res");
            if std::fs::write(&res_path, &res_bytes).is_ok() {
                println!("cargo:rustc-link-arg-bins={}", res_path.display());
            }
        }
    }
}
