//! GDI+ codecs. Keep the encoded image in memory until it fits the transport.
use super::{parse_idcrgb1, phone_size, DesktopError};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;
use std::{
    ffi::c_void,
    fs,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Graphics::GdiPlus::{
            EncoderParameter, EncoderParameterValueTypeLong, EncoderParameters, EncoderQuality,
            GdipCreateBitmapFromScan0, GdipDeleteGraphics, GdipDisposeImage, GdipDrawImageRectI,
            GdipGetImageGraphicsContext, GdipGetImageHeight, GdipGetImageWidth,
            GdipLoadImageFromFile, GdipSaveImageToStream, GdiplusShutdown, GdiplusStartup,
            GdiplusStartupInput, GpImage, Status,
        },
        UI::Shell::{
            IStream_Read, IStream_Reset, IStream_Size, IUnknown_AtomicRelease, SHCreateMemStream,
        },
    },
};

const PNG: GUID = GUID::from_u128(0x557cf406_1a04_11d3_9a73_0000f81ef32e);
const JPEG: GUID = GUID::from_u128(0x557cf401_1a04_11d3_9a73_0000f81ef32e);
const RGB32: i32 = 0x22009;

fn check(status: Status) -> Result<()> {
    ensure!(status == 0, "GDI+ status {status}");
    Ok(())
}

struct Image(*mut GpImage);
impl Drop for Image {
    fn drop(&mut self) {
        unsafe {
            GdipDisposeImage(self.0);
        }
    }
}
struct Stream(*mut c_void);
impl Drop for Stream {
    fn drop(&mut self) {
        unsafe {
            IUnknown_AtomicRelease(&mut self.0);
        }
    }
}

fn convert<T>(f: impl FnOnce() -> Result<T>) -> Result<T, DesktopError> {
    let mut token = 0;
    let input = GdiplusStartupInput {
        GdiplusVersion: 1,
        SuppressExternalCodecs: 1,
        ..Default::default()
    };
    let result = unsafe {
        check(GdiplusStartup(&mut token, &input, null_mut())).and_then(|_| {
            let result = f();
            GdiplusShutdown(token);
            result
        })
    };
    result.map_err(|e| DesktopError::Conversion(e.to_string()))
}

fn save(image: &Image, out: &Path, quality: Option<u32>) -> Result<bool> {
    let mut value = quality.unwrap_or_default();
    let params = EncoderParameters {
        Count: 1,
        Parameter: [EncoderParameter {
            Guid: EncoderQuality,
            NumberOfValues: 1,
            Type: EncoderParameterValueTypeLong as u32,
            Value: (&mut value as *mut u32).cast(),
        }],
    };
    let (codec, limit, args) = if quality.is_some() {
        (&JPEG, 1843200, &params as *const _)
    } else {
        (&PNG, 2359296, null())
    };
    unsafe {
        let stream = Stream(SHCreateMemStream(null(), 0));
        ensure!(!stream.0.is_null(), "cannot create image stream");
        check(GdipSaveImageToStream(image.0, stream.0, codec, args))?;
        let mut size = 0;
        ensure!(
            IStream_Size(stream.0, &mut size) == 0 && size > 0,
            "invalid image size"
        );
        if size > limit {
            return Ok(false);
        }
        let mut bytes = vec![0u8; size as usize];
        ensure!(
            IStream_Reset(stream.0) == 0
                && IStream_Read(stream.0, bytes.as_mut_ptr().cast(), size as u32) == 0,
            "cannot read image stream"
        );
        fs::write(out, STANDARD.encode(bytes))?;
    }
    Ok(true)
}

pub fn png(file: &Path, out: &Path) -> Result<String, DesktopError> {
    convert(|| {
        let (m, rgb) = parse_idcrgb1(&fs::read(file)?).map_err(anyhow::Error::msg)?;
        ensure!(m.width > 0 && m.height > 0, "invalid capture size");
        // GDI+ reads BGRX rows from the caller's buffer until disposal.
        let pixels: Vec<u8> = rgb
            .chunks_exact(3)
            .flat_map(|p| [p[2], p[1], p[0], 255])
            .collect();
        let mut bitmap = null_mut();
        unsafe {
            check(GdipCreateBitmapFromScan0(
                m.width.try_into()?,
                m.height.try_into()?,
                i32::try_from(u64::from(m.width) * 4)?,
                RGB32,
                pixels.as_ptr(),
                &mut bitmap,
            ))?;
        }
        let image = Image(bitmap.cast());
        // C345: JPEG first, as on Linux. A PNG of a photo wallpaper is about 2 MB (60 upload chunks)
        // and did not reach the server before the task expired; PNG stays only as the last resort.
        let mut saved = false;
        for quality in [70, 55, 40] {
            if save(&image, out, Some(quality))? {
                saved = true;
                break;
            }
        }
        if !saved && !save(&image, out, None)? {
            return Ok(None);
        }
        Ok(Some(
            json!([
                m.width,
                m.height,
                m.src_width,
                m.src_height,
                m.origin_x,
                m.origin_y
            ])
            .to_string(),
        ))
    })?
    .ok_or_else(|| DesktopError::Failed("capture too large".into()))
}

pub fn jpeg(file: &Path, out: &Path) -> Result<String, DesktopError> {
    convert(|| unsafe {
        let path: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
        let mut source = null_mut();
        check(GdipLoadImageFromFile(path.as_ptr(), &mut source))?;
        let source = Image(source);
        let (mut w, mut h) = (0, 0);
        check(GdipGetImageWidth(source.0, &mut w))?;
        check(GdipGetImageHeight(source.0, &mut h))?;
        ensure!(w > 0 && h > 0, "invalid phone image");
        let (width, height) = phone_size(w, h);
        let image = if width == w {
            source
        } else {
            let mut bitmap = null_mut();
            let (dw, dh) = (width as i32, height.try_into()?);
            check(GdipCreateBitmapFromScan0(
                dw,
                dh,
                0,
                RGB32,
                null(),
                &mut bitmap,
            ))?;
            let dest = Image(bitmap.cast());
            let mut graphics = null_mut();
            check(GdipGetImageGraphicsContext(dest.0, &mut graphics))?;
            let status = GdipDrawImageRectI(graphics, source.0, 0, 0, dw, dh);
            GdipDeleteGraphics(graphics);
            check(status)?;
            dest
        };
        for quality in [70, 55, 40, 30] {
            if save(&image, out, Some(quality))? {
                return Ok(json!({"mime":"image/jpeg","width":width,"height":height}).to_string());
            }
        }
        anyhow::bail!("phone image too large")
    })
}
