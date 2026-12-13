//! Per-app tunnel "choose from File Explorer": the native
//! Windows open-file dialog (Explorer-style, `.exe` filter,
//! multi-select) plus best-effort exe icon extraction for the
//! selected-apps list.
//!
//! No new dependency: the dialog and icon APIs come from the
//! already-present `windows-sys` (comdlg32 `GetOpenFileNameW`,
//! shell32 `SHGetFileInfoW`), and the icon PNG encoding reuses
//! the already-present `image` + `base64` crates. There is no
//! Tauri dialog plugin / `rfd` in this workspace, and adding
//! one just for this would pull a whole plugin + capability
//! surface for a single native call.
//!
//! The picked full paths are stored as-is in
//! `Settings::tunnel_processes` (entries may be bare names or
//! full paths): sing-box emits them as `process_path`, the
//! Xray/MASQUE helper path enforces them by WFP app-id, which
//! also covers future launches of an app that is not running
//! yet — the whole point of picking from Explorer instead of
//! typing a name.

use serde::Serialize;

/// One app chosen in the dialog (or described for the list).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedApp {
    /// Full exe path, exactly as Explorer returned it.
    pub path: String,
    /// Display name: the exe basename.
    pub name: String,
    /// `data:image/png;base64,…` icon, when extraction worked.
    /// Best-effort only — the UI falls back to name + path.
    pub icon: Option<String>,
}

fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// Parse the `OPENFILENAMEW.lpstrFile` buffer after a
/// multi-select open dialog: either one full path, or
/// `directory\0name1\0name2\0…\0\0`. Pure, so the shape is
/// unit-tested off Windows.
fn parse_open_file_buffer(buf: &[u16]) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0;
    for (i, &c) in buf.iter().enumerate() {
        if c == 0 {
            if i == start {
                break; // empty part = end of list
            }
            parts.push(String::from_utf16_lossy(&buf[start..i]));
            start = i + 1;
        }
    }
    match parts.len() {
        0 => Vec::new(),
        1 => parts,
        _ => {
            let dir = parts[0].trim_end_matches(['\\', '/']);
            parts[1..]
                .iter()
                .map(|name| format!("{dir}\\{name}"))
                .collect()
        }
    }
}

/// RGBA pixels -> PNG data URL for the webview `<img>`.
/// `None` on any inconsistency (best-effort icon).
fn rgba_png_data_url(width: u32, height: u32, rgba: &[u8]) -> Option<String> {
    use base64::Engine;
    if width == 0 || height == 0 || rgba.len() != (width * height * 4) as usize {
        return None;
    }
    let img = image::RgbaImage::from_raw(width, height, rgba.to_vec())?;
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut png, image::ImageFormat::Png)
        .ok()?;
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png.into_inner())
    ))
}

/// Open the native dialog (blocking; call via spawn_blocking).
/// Empty vec = user cancelled. `title`/`filter_label` come from
/// the frontend so the dialog follows the app language.
#[cfg(windows)]
fn pick_exe_paths(owner: isize, title: &str, filter_label: &str) -> Result<Vec<String>, String> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_EXPLORER,
        OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    // Filter pairs are NUL-separated, double NUL at the end.
    let mut filter: Vec<u16> = Vec::new();
    for part in [filter_label, "*.exe"] {
        filter.extend(part.encode_utf16());
        filter.push(0);
    }
    filter.push(0);
    let title_w = wide(title);
    let def_ext = wide("exe");
    // Roomy multi-select buffer (many long paths).
    let mut file_buf = vec![0u16; 32 * 1024];

    // SAFETY: OPENFILENAMEW is zeroed then fully initialised;
    // every pointer refers to a buffer that outlives the call,
    // and lpstrFile/nMaxFile describe file_buf exactly.
    let ok = unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner as windows_sys::Win32::Foundation::HWND;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title_w.as_ptr();
        ofn.lpstrDefExt = def_ext.as_ptr();
        ofn.Flags = OFN_EXPLORER
            | OFN_ALLOWMULTISELECT
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR;
        GetOpenFileNameW(&mut ofn)
    };
    if ok == 0 {
        // Extended error 0 = the user simply cancelled.
        let err = unsafe { CommDlgExtendedError() };
        if err == 0 {
            return Ok(Vec::new());
        }
        return Err(format!("file dialog failed (error 0x{err:04x})"));
    }
    Ok(parse_open_file_buffer(&file_buf))
}

#[cfg(not(windows))]
fn pick_exe_paths(_owner: isize, _title: &str, _filter_label: &str) -> Result<Vec<String>, String> {
    Err("choosing an app from File Explorer is only available on Windows".to_string())
}

/// Best-effort exe icon as a PNG data URL: shell icon ->
/// color/mask bitmaps -> 32bpp DIBits -> RGBA. Any failure is
/// `None` (the row still shows name + path).
#[cfg(windows)]
fn exe_icon_data_url(path: &str) -> Option<String> {
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BI_RGB, DIB_RGB_COLORS, HBITMAP, HGDIOBJ,
    };
    use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: every handle obtained below is checked and
    // released exactly once on all paths; buffers handed to
    // GetDIBits are sized from the bitmap's own dimensions.
    unsafe {
        let mut info: SHFILEINFOW = std::mem::zeroed();
        let got = SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut info,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if got == 0 || info.hIcon.is_null() {
            return None;
        }
        let icon = info.hIcon;
        let result = (|| {
            let mut icon_info: ICONINFO = std::mem::zeroed();
            if GetIconInfo(icon, &mut icon_info) == 0 {
                return None;
            }
            let color = icon_info.hbmColor;
            let mask = icon_info.hbmMask;
            let pixels = (|| {
                if color.is_null() {
                    return None; // monochrome icon: no color bitmap
                }
                let mut bmp: BITMAP = std::mem::zeroed();
                if GetObjectW(
                    color as HGDIOBJ,
                    std::mem::size_of::<BITMAP>() as i32,
                    &mut bmp as *mut BITMAP as *mut core::ffi::c_void,
                ) == 0
                {
                    return None;
                }
                let (w, h) = (bmp.bmWidth, bmp.bmHeight);
                if w <= 0 || h <= 0 || w > 256 || h > 256 {
                    return None;
                }
                let dc = CreateCompatibleDC(std::ptr::null_mut());
                if dc.is_null() {
                    return None;
                }
                let read = |bitmap: HBITMAP| -> Option<Vec<u8>> {
                    let mut bmi: BITMAPINFO = std::mem::zeroed();
                    bmi.bmiHeader.biSize = std::mem::size_of::<
                        windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER,
                    >() as u32;
                    bmi.bmiHeader.biWidth = w;
                    bmi.bmiHeader.biHeight = -h; // top-down rows
                    bmi.bmiHeader.biPlanes = 1;
                    bmi.bmiHeader.biBitCount = 32;
                    bmi.bmiHeader.biCompression = BI_RGB;
                    let mut buf = vec![0u8; (w * h * 4) as usize];
                    let lines = GetDIBits(
                        dc,
                        bitmap,
                        0,
                        h as u32,
                        buf.as_mut_ptr() as *mut core::ffi::c_void,
                        &mut bmi,
                        DIB_RGB_COLORS,
                    );
                    (lines == h).then_some(buf)
                };
                let bgra = read(color);
                let mask_bgra = if mask.is_null() { None } else { read(mask) };
                DeleteDC(dc);
                let bgra = bgra?;
                // BGRA -> RGBA. Old icons carry no alpha channel
                // (all zero): derive it from the mask bitmap
                // (white = transparent), else fully opaque.
                let has_alpha = bgra.iter().skip(3).step_by(4).any(|&a| a != 0);
                let mut rgba = vec![0u8; bgra.len()];
                for (i, px) in bgra.chunks_exact(4).enumerate() {
                    rgba[i * 4] = px[2];
                    rgba[i * 4 + 1] = px[1];
                    rgba[i * 4 + 2] = px[0];
                    rgba[i * 4 + 3] = if has_alpha {
                        px[3]
                    } else if let Some(mask) = &mask_bgra {
                        if mask[i * 4] == 0 {
                            255
                        } else {
                            0
                        }
                    } else {
                        255
                    };
                }
                rgba_png_data_url(w as u32, h as u32, &rgba)
            })();
            if !color.is_null() {
                DeleteObject(color as HGDIOBJ);
            }
            if !mask.is_null() {
                DeleteObject(mask as HGDIOBJ);
            }
            pixels
        })();
        DestroyIcon(icon);
        result
    }
}

#[cfg(not(windows))]
fn exe_icon_data_url(_path: &str) -> Option<String> {
    None
}

/// "Choose from File Explorer" for the per-app tunnel list.
/// Returns the picked apps (name + best-effort icon); the
/// frontend merges them into `tunnelProcesses` with the same
/// case-insensitive dedupe the core applies.
#[tauri::command]
pub async fn pick_tunnel_apps(
    window: tauri::Window,
    title: String,
    filter_label: String,
) -> Result<Vec<PickedApp>, String> {
    #[cfg(windows)]
    let owner = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let owner = {
        let _ = &window;
        0isize
    };
    tauri::async_runtime::spawn_blocking(move || {
        let paths = pick_exe_paths(owner, &title, &filter_label)?;
        let mut out: Vec<PickedApp> = Vec::new();
        for path in paths {
            if out
                .iter()
                .any(|a: &PickedApp| a.path.eq_ignore_ascii_case(&path))
            {
                continue;
            }
            out.push(PickedApp {
                name: basename(&path),
                icon: exe_icon_data_url(&path),
                path,
            });
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("file dialog task failed: {e}"))?
}

/// Icon for an already-saved picked path (list re-render after
/// restart). Best-effort: `None` keeps the name + path row.
#[tauri::command]
pub async fn app_icon(path: String) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || exe_icon_data_url(&path))
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(parts: &[&str]) -> Vec<u16> {
        let mut buf = Vec::new();
        for part in parts {
            buf.extend(part.encode_utf16());
            buf.push(0);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn open_file_buffer_single_and_multi() {
        assert_eq!(
            parse_open_file_buffer(&wide(&[r"C:\Games\game.exe"])),
            vec![r"C:\Games\game.exe".to_string()]
        );
        assert_eq!(
            parse_open_file_buffer(&wide(&[r"C:\Games", "a.exe", "b.exe"])),
            vec![r"C:\Games\a.exe".to_string(), r"C:\Games\b.exe".to_string()]
        );
        // Root directory keeps exactly one separator.
        assert_eq!(
            parse_open_file_buffer(&wide(&[r"C:\", "a.exe"])),
            vec![r"C:\a.exe".to_string()]
        );
        assert!(parse_open_file_buffer(&[0, 0]).is_empty());
    }

    #[test]
    fn icon_png_data_url_shape() {
        let url = rgba_png_data_url(1, 1, &[255, 0, 0, 255]).unwrap();
        assert!(url.starts_with("data:image/png;base64,iVBOR"));
        assert!(rgba_png_data_url(2, 2, &[0; 4]).is_none());
        assert!(rgba_png_data_url(0, 1, &[]).is_none());
    }
}
