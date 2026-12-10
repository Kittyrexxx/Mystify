use std::env;
use std::io;

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=src/mystify.ico");

    if env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("src/mystify.ico");
        res.compile()?;
    }

    Ok(())
}