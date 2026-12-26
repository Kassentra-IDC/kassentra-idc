//! Устойчивая идентичность устройства.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use idc_core::error::{IdcError, Result};
use idc_core::ids::new_id;

/// Возвращает идентификатор устройства из `<data_dir>/device-id`.
/// При первом запуске создаёт файл (права 0600) и больше не меняет значение.
pub fn device_id(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("device-id");
    if let Some(id) = read_id(&path)? {
        return Ok(id);
    }

    create_private_dir(data_dir)?;
    let id = new_id("dev");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&path) {
        Ok(mut f) => {
            f.write_all(id.as_bytes())
                .map_err(|e| IdcError::Io(format!("{}: {e}", path.display())))?;
            f.sync_all()
                .map_err(|e| IdcError::Io(format!("{}: {e}", path.display())))?;
            Ok(id)
        }
        // Параллельный запуск уже создал файл — читаем чужое значение.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_id(&path)?
            .ok_or_else(|| IdcError::Io(format!("{}: empty device id", path.display()))),
        Err(e) => Err(IdcError::Io(format!("{}: {e}", path.display()))),
    }
}

fn read_id(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let t = text.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                Ok(Some(t.to_string()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(IdcError::Io(format!("{}: {e}", path.display()))),
    }
}

fn create_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| IdcError::Io(format!("{}: {e}", dir.display())))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| IdcError::Io(format!("{}: {e}", dir.display())))
    }
}
