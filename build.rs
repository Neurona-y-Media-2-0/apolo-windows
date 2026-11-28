use std::env;
use std::fs;
use std::path::PathBuf;

fn push_ico_entry(buf: &mut Vec<u8>, width: u8, height: u8, png: &[u8], offset: u32) {
    buf.push(width);
    buf.push(height);
    buf.push(0); // color count
    buf.push(0); // reserved
    buf.extend_from_slice(&1u16.to_le_bytes()); // planes
    buf.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
    buf.extend_from_slice(&(png.len() as u32).to_le_bytes());
    buf.extend_from_slice(&offset.to_le_bytes());
}

fn build_ico(png32: &[u8], png128: &[u8]) -> Vec<u8> {
    let header_len = 6u32 + 2 * 16u32;
    let offset32 = header_len;
    let offset128 = header_len + png32.len() as u32;

    let mut ico = Vec::with_capacity(header_len as usize + png32.len() + png128.len());
    ico.extend_from_slice(&[0, 0, 1, 0, 2, 0]);
    push_ico_entry(&mut ico, 32, 32, png32, offset32);
    push_ico_entry(&mut ico, 128, 128, png128, offset128);
    ico.extend_from_slice(png32);
    ico.extend_from_slice(png128);
    ico
}

fn main() {
    println!("cargo:rerun-if-changed=assets/icon-safe-32.png");
    println!("cargo:rerun-if-changed=assets/icon-safe-128.png");

    if env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let png32 = fs::read("assets/icon-safe-32.png").expect("read assets/icon-safe-32.png");
        let png128 = fs::read("assets/icon-safe-128.png").expect("read assets/icon-safe-128.png");
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let ico_path = out_dir.join("aegisqro.ico");
        fs::write(&ico_path, build_ico(&png32, &png128)).expect("write aegisqro.ico");

        let mut res = winresource::WindowsResource::new();
        res.set_icon(ico_path.to_str().expect("ico path"));
        res.compile().expect("compile Windows icon resource");
    }
}
