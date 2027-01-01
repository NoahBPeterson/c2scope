//! The unforced and the forced program linked and run: do they print the same? (--run)
use crate::stop::{stop, Result};
use toolchain::error::io;
use toolchain::msvc::Msvc;
use toolchain::paths::{abspath, basename, exists, is_file, join, list, NATIVE};
use toolchain::process::Ran;
use toolchain::{builds::Arch, Notes, workspace::Workspace};
use std::time::Duration;

fn tail(s: &str) -> &str {
    s.char_indices().rev().nth(1499).map_or(s, |(k, _)| &s[k..])
}

/// An x64 kernel32.lib made from wine's exports (the SDK copy has none), in the directory it is kept in.
fn kernel32(ws: &Workspace, m: &Msvc, notes: &Notes) -> Result<String> {
    let dir = ws.path("work/c2force64/lib");
    let lib = join(&dir, "kernel32.lib");
    if exists(&lib) {
        return Ok(dir);
    }
    const DLL: &str = "wine/x86_64-windows/kernel32.dll";
    let mut at: Vec<String> = list("/Applications").into_iter().filter(|a| a.starts_with("Wine") && a.ends_with(".app"))
        .map(|a| format!("/Applications/{a}/Contents/Resources/wine/lib/{DLL}")).collect();
    at.extend(list("/usr").into_iter().filter(|a| a.starts_with("lib")).map(|a| format!("/usr/{a}/{DLL}")));
    let Some(dll) = at.into_iter().find(|p| is_file(p)) else {
        return stop("c2force: --run on x64 needs an x64 kernel32.lib (the SDK copy has none) and found no wine x86_64-windows/kernel32.dll to make one from");
    };
    io(&dir, std::fs::create_dir_all(&dir))?;
    let def = join(&dir, "kernel32.def");
    let names = exports(&io(&dll, std::fs::read(&dll))?).ok_or(format!("c2force: {dll}: no export table"))?;
    io(&def, std::fs::write(&def, format!("LIBRARY kernel32.dll\nEXPORTS\n{}", names.iter().map(|n| format!("  {n}\n")).collect::<String>())))?;
    let r = m.run("lib", &["/nologo".into(), "/machine:x64".into(), format!("/def:{def}"), format!("/out:{lib}")], None, notes)?.ran;
    if r.status != 0 {
        return stop(format!("c2force: lib /def failed\n{}", tail(&r.text)));
    }
    Ok(dir)
}

/// The names a PE image exports.
fn exports(b: &[u8]) -> Option<Vec<String>> {
    let word = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize);
    let half = |o: usize| Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize);
    let pe = word(0x3c)?;
    let (nsec, opt) = (half(pe + 6)?, half(pe + 20)?);
    let dirs = pe + 24 + if half(pe + 24)? == 0x20b { 112 } else { 96 };
    let file = |rva: usize| {
        (0..nsec).map(|k| pe + 24 + opt + 40 * k).find_map(|h| {
            let (size, va, raw) = (word(h + 16)?, word(h + 12)?, word(h + 20)?);
            (va..va + size).contains(&rva).then(|| rva - va + raw)
        })
    };
    let dir = file(word(dirs)?)?;
    let (n, table) = (word(dir + 24)?, file(word(dir + 32)?)?);
    (0..n).map(|k| {
        let s = b.get(file(word(table + 4 * k)?)?..)?;
        Some(s.iter().take_while(|c| **c != 0).map(|c| *c as char).collect())
    }).collect()
}

/// Link each object (and the driver, unless it is `-`: the source has its own main) and run it.
pub fn both(ws: &Workspace, driver: &str, objs: [&str; 2], keep: &str, arch: Arch, notes: &Notes) -> Result<Vec<Ran>> {
    let m = Msvc::selected(ws)?;
    let libs = if arch == Arch::X64 {
        vec![format!("/LIBPATH:{}", kernel32(ws, &m, notes)?), "/NODEFAULTLIB:uuid.lib".to_string()]
    } else {
        // (the 2012 tree has no Windows SDK of its own: the 2005 one's)
        let tc = ws.path("work/toolchain");
        list(&tc).into_iter().filter(|d| d.starts_with("vs2005")).map(|d| join(&tc, &format!("{d}/SDK/Lib"))).filter(|p| exists(p)).take(1)
            .map(|p| format!("/LIBPATH:{p}")).collect()
    };
    let d = join(keep, "run");
    io(&d, std::fs::create_dir_all(&d))?;
    let mut more = vec![];
    if driver != "-" {
        let obj = join(&d, "driver.obj");
        let r = m.run("cl", &["/nologo".into(), "/c".into(), "/O2".into(), "/EHsc".into(), format!("/Fo{obj}"), abspath(driver)], None, notes)?.ran;
        if r.status != 0 {
            return stop(format!("c2force: driver compile failed\n{}", tail(&r.text)));
        }
        more.push(obj);
    }
    let mut out = vec![];
    for (k, o) in objs.iter().enumerate() {
        let exe = join(&d, &format!("p{k}.exe"));
        let mut args = vec!["/nologo".to_string(), format!("/OUT:{exe}")];
        args.extend(libs.iter().chain(&more).cloned().chain([o.to_string()]));
        let r = m.run("link", &args, None, notes)?.ran;
        if r.status != 0 {
            return stop(format!("c2force: link failed\n{}", tail(&r.text)));
        }
        let env = m.env();
        m.ensure_wine(&env, false)?;
        let cmd: Vec<String> = if NATIVE { vec![exe] } else { vec!["wine".into(), exe] };
        let name = join(&d, &format!("p{k}.txt"));
        let file = io(&name, std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&name))?;
        let Some(status) = toolchain::msvc::start(&cmd, &env, &file, Some(Duration::from_secs(300)))? else {
            return stop(format!("c2force: {} ran over 300 s", basename(&name)));
        };
        let text: String = io(&name, std::fs::read(&name))?.iter().map(|c| *c as char).collect();
        out.push(Ran { status, text: text.replace("\r\n", "\n") });
    }
    Ok(out)
}
