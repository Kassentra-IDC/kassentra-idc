//! Безопасные пути на cap-std.
//!
//! Содержание обеспечивается самим открытием относительно дескриптора корня (`Dir`):
//! на Linux это `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`, на остальных ОС —
//! пошаговое разрешение компонентов внутри cap-primitives. Проверка имени для
//! исключения служебных папок дополняет проверки открытых дескрипторов.
//!
//! Дополнительные проверки после открытия (уже по дескриптору, без повторного
//! разрешения пути):
//! - точка монтирования: `st_dev` открытого объекта и всех промежуточных каталогов
//!   обязан совпадать с `st_dev` корня;
//! - защищённые каталоги: путь из `/proc/self/fd` не должен попадать в список
//!   запрещённых (каталог состояния агента), даже если внутрь корня ведёт симлинк;
//! - hard links: в ограниченном профиле файлы с числом ссылок больше одной не читаются.
//!
//! Ограничения: проверка `st_dev` выполняется только по каталогам, поэтому
//! bind-монтирование отдельного файла (например, `/etc/hosts` в контейнере)
//! не обнаруживается; bind-монтирование каталога того же устройства тоже
//! не обнаруживается. Проверка через `/proc/self/fd` работает только на Linux.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cap_std::fs::{Dir, File, Metadata, OpenOptions};

use crate::error::{IdcError, Result};

pub const PRIVATE_FOLDER: &str = "This folder belongs to Kassentra IDC.";

pub struct Root {
    pub path: PathBuf,
    pub dir: Arc<Dir>,
    /// Устройство файловой системы корня (`st_dev`); 0 там, где понятия нет.
    dev: u64,
}

pub struct Guard {
    roots: Vec<Root>,
    allow_symlinks: bool,
    /// Каталоги, закрытые для доступа даже внутри разрешённых корней.
    denied: Vec<PathBuf>,
}

fn denied(msg: impl Into<String>) -> IdcError {
    IdcError::PathDenied(msg.into())
}

#[cfg(unix)]
fn dev_of(meta: &Metadata) -> u64 {
    use cap_std::fs::MetadataExt;
    meta.dev()
}

#[cfg(not(unix))]
fn dev_of(_meta: &Metadata) -> u64 {
    0
}

/// Число имён (hard links) открытого файла. На Windows его знает только сам открытый файл;
/// если система не ответила, файл считается имеющим второе имя.
#[cfg(unix)]
pub fn names_of(_file: &File, meta: &Metadata) -> u64 {
    use cap_std::fs::MetadataExt;
    meta.nlink()
}

#[cfg(windows)]
pub fn names_of(file: &File, _meta: &Metadata) -> u64 {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut [u32; 13]) -> i32;
    }
    // BY_HANDLE_FILE_INFORMATION: 13 DWORD подряд, nNumberOfLinks — одиннадцатый.
    let mut info = [0u32; 13];
    // SAFETY: дескриптор открыт на время вызова, буфер ровно в размер структуры (52 байта).
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return 2;
    }
    u64::from(info[10])
}

/// Имя файла, которое Windows откроет ровно под этим именем: без альтернативных потоков (`:`),
/// без точки или пробела в конце (Win32 их отбрасывает) и без имён устройств.
pub fn windows_name_ok(name: &str) -> bool {
    if name.contains(':') || name.ends_with(['.', ' ']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let stem = stem.to_ascii_uppercase();
    let numbered = |p: &str| {
        stem.strip_prefix(p).is_some_and(|n| {
            let mut c = n.chars();
            matches!(
                (c.next(), c.next()),
                (Some('0'..='9' | '¹' | '²' | '³'), None)
            )
        })
    };
    !(matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || numbered("COM")
        || numbered("LPT"))
}

/// Точка повторной обработки (ссылка, junction) у уже открытого объекта Windows.
#[cfg(windows)]
fn is_reparse(meta: &Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

/// Отказ по пути: выход за корень, симлинк под `O_NOFOLLOW`, не каталог.
/// `ErrorKind::FilesystemLoop` и `NotADirectory` ещё нестабильны, поэтому коды берём сырыми.
fn is_path_refusal(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    match e.raw_os_error() {
        #[cfg(unix)]
        Some(code) => code == libc::ELOOP || code == libc::ENOTDIR,
        #[cfg(windows)]
        Some(code) => {
            // ERROR_STOPPED_ON_SYMLINK, ERROR_CANT_RESOLVE_FILENAME
            code == 681 || code == 1921
        }
        #[cfg(not(any(unix, windows)))]
        Some(_) => false,
        None => false,
    }
}

/// Классифицирует ошибку открытия. `strict` — ограниченный профиль: любая ошибка,
/// кроме «не найдено», считается отказом по пути (симлинк, не каталог, выход за корень).
fn classify(e: &std::io::Error, what: &str, strict: bool) -> IdcError {
    if e.kind() == std::io::ErrorKind::NotFound {
        return IdcError::NotFound(what.to_string());
    }
    if is_path_refusal(e) {
        return denied(what.to_string());
    }
    if strict {
        denied(format!("{what}: {e}"))
    } else {
        IdcError::Io(format!("{what}: {e}"))
    }
}
impl Guard {
    pub fn open(roots: &[PathBuf], allow_symlinks: bool) -> Result<Self> {
        Self::open_with_denied(roots, allow_symlinks, &[])
    }

    /// Открывает корни и запоминает закрытые каталоги (например, каталог состояния агента).
    pub fn open_with_denied(
        roots: &[PathBuf],
        allow_symlinks: bool,
        denied: &[PathBuf],
    ) -> Result<Self> {
        if roots.is_empty() {
            return Err(IdcError::InvalidArgs("no roots configured".into()));
        }
        let mut out = Vec::new();
        for r in roots {
            let dir = Dir::open_ambient_dir(r, cap_std::ambient_authority())
                .map_err(|e| IdcError::Io(format!("root {}: {e}", r.display())))?;
            let canon = canonical(r)
                .map_err(|e| IdcError::NotFound(format!("root {}: {e}", r.display())))?;
            let dev = dir.dir_metadata().map(|m| dev_of(&m)).unwrap_or(0);
            out.push(Root {
                path: canon,
                dir: Arc::new(dir),
                dev,
            });
        }
        let mut denied = denied.to_vec();
        denied.sort();
        denied.dedup();
        for index in 0..denied.len() {
            if let Ok(real) = canonical(&denied[index]) {
                if !denied.contains(&real) {
                    denied.push(real);
                }
            }
        }
        Ok(Self {
            roots: out,
            allow_symlinks,
            denied,
        })
    }

    pub fn dir(&self, index: usize) -> &Dir {
        &self.roots[index].dir
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Разрешены ли симлинки внутри корней (доверенный профиль).
    pub fn allows_symlinks(&self) -> bool {
        self.allow_symlinks
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Канонический путь корня — для отображения и для записи в журнал аудита.
    pub fn root_path(&self, index: usize) -> &Path {
        &self.roots[index].path
    }

    /// Все канонические корни — для системных сведений.
    pub fn root_paths(&self) -> Vec<String> {
        self.roots
            .iter()
            .map(|r| r.path.display().to_string())
            .collect()
    }

    /// Закрытые каталоги.
    pub fn denied_paths(&self) -> Vec<String> {
        self.denied
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    pub fn check_path(&self, path: &Path, moving: bool) -> Result<()> {
        let check = |p: &Path| {
            if self.is_denied_path(p)
                || moving && self.denied.iter().any(|d| strip_root(d, p).is_some())
            {
                return Err(denied(PRIVATE_FOLDER));
            }
            Ok(())
        };
        check(path)?;
        if !self.denied.is_empty() {
            for parent in path.ancestors() {
                match canonical(parent) {
                    Ok(real) => {
                        check(&real.join(path.strip_prefix(parent).unwrap()))?;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(IdcError::Io(e.to_string())),
                }
            }
        }
        Ok(())
    }

    /// Для обхода каталогов: ссылки обход не раскрывает, поэтому достаточно имени.
    pub fn hides(&self, p: &Path) -> bool {
        self.is_denied_path(p)
    }

    fn is_denied_path(&self, p: &Path) -> bool {
        self.denied.iter().any(|d| strip_root(p, d).is_some())
    }

    /// Проверка открытого файла: защищённые каталоги и hard links.
    ///
    /// `st_dev` у файла не проверяется: на overlayfs обычные файлы и каталоги
    /// возвращают разные устройства, и проверка давала бы ложные отказы.
    /// Точки монтирования проверяются по каталогам (`verify_dir`, `verify_chain`).
    pub fn verify_file(&self, file: &File, meta: &Metadata, what: &str) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            self.check_denied_fd(file.as_raw_fd(), what)?;
        }
        #[cfg(windows)]
        self.check_handle(file)?;
        #[cfg(windows)]
        if !self.allow_symlinks && is_reparse(meta) {
            return Err(denied(format!("{what} is a link")));
        }
        #[cfg(not(unix))]
        {
            let _ = (file, meta, what);
        }
        if !self.allow_symlinks && meta.is_file() && names_of(file, meta) > 1 {
            return Err(denied(format!(
                "{what} has hard links; not allowed in the restricted profile"
            )));
        }
        Ok(())
    }

    /// Проверяет все каталоги пути, кроме последнего компонента (доверенный профиль,
    /// где путь разрешается одним открытием и промежуточные каталоги не открываются).
    fn verify_chain(&self, index: usize, rel: &Path) -> Result<()> {
        let dir = self.dir(index);
        let what = rel.display().to_string();
        let comps: Vec<_> = rel
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        if comps.len() < 2 {
            return Ok(());
        }
        let mut prefix = PathBuf::new();
        for comp in &comps[..comps.len() - 1] {
            prefix.push(comp);
            let opened = dir
                .open_dir(&prefix)
                .map_err(|e| classify(&e, &what, false))?;
            self.verify_dir(index, &opened, &what)?;
        }
        Ok(())
    }

    /// Проверка открытого каталога: точка монтирования и защищённые каталоги.
    fn verify_dir(&self, index: usize, dir: &Dir, what: &str) -> Result<()> {
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt;
            use std::os::unix::io::AsRawFd;
            let meta = dir
                .dir_metadata()
                .map_err(|e| IdcError::Io(format!("{what}: {e}")))?;
            if meta.dev() != self.roots[index].dev {
                return Err(denied(format!(
                    "{what} is on another filesystem than its root (mount point)"
                )));
            }
            self.check_denied_fd(dir.as_raw_fd(), what)?;
        }
        #[cfg(windows)]
        self.check_handle(dir)?;
        #[cfg(not(unix))]
        {
            let _ = (index, dir, what);
        }
        Ok(())
    }

    #[cfg(windows)]
    fn check_handle(&self, object: &impl std::os::windows::io::AsRawHandle) -> Result<()> {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFinalPathNameByHandleW(
                handle: *mut std::ffi::c_void,
                path: *mut u16,
                len: u32,
                flags: u32,
            ) -> u32;
        }
        if self.denied.is_empty() {
            return Ok(());
        }
        let mut buf = vec![0u16; 32768];
        // The handle stays open and the buffer holds len UTF-16 units.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                object.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                0,
            )
        } as usize;
        if n == 0 || n >= buf.len() {
            return Err(denied("cannot resolve file handle"));
        }
        let real = normal_path(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])));
        if self.is_denied_path(&real) {
            return Err(denied(PRIVATE_FOLDER));
        }
        Ok(())
    }

    /// Путь, который реально открыт дескриптором, не должен вести в закрытый каталог.
    #[cfg(unix)]
    fn check_denied_fd(&self, fd: std::os::raw::c_int, what: &str) -> Result<()> {
        if self.denied.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let real = std::fs::read_link(format!("/proc/self/fd/{fd}"))
                .map_err(|e| IdcError::Io(e.to_string()))?;
            if self.is_denied_path(&real) {
                return Err(denied(PRIVATE_FOLDER));
            }
        }
        let _ = (fd, what);
        Ok(())
    }

    /// Сопоставляет абсолютный путь с корнем и возвращает относительный путь.
    /// При наличии закрытых каталогов проверяет также разрешённый путь.
    pub fn locate(&self, candidate: &str) -> Result<(usize, PathBuf)> {
        if candidate.trim().is_empty() {
            return Err(IdcError::InvalidArgs("path is empty".into()));
        }
        let raw = Path::new(candidate);
        if !raw.is_absolute() {
            return Err(IdcError::InvalidArgs("path must be absolute".into()));
        }
        if raw.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(IdcError::InvalidArgs(
                "parent traversal (..) is not allowed".into(),
            ));
        }
        #[cfg(windows)]
        if raw
            .components()
            .any(|c| matches!(c, Component::Normal(n) if !n.to_str().is_some_and(windows_name_ok)))
        {
            return Err(IdcError::InvalidArgs(
                "this file name is not allowed on Windows".into(),
            ));
        }

        for (i, root) in self.roots.iter().enumerate() {
            if let Some(rel) = strip_root(raw, &root.path) {
                self.check_path(raw, false)?;
                if rel.as_os_str().is_empty() {
                    return Ok((i, PathBuf::from(".")));
                }
                return Ok((i, rel));
            }
        }
        Err(denied(format!("{candidate} is outside allowed roots")))
    }
    /// Открывает все компоненты пути, кроме последнего, по шагам: каждый шаг — одно
    /// открытие относительно уже открытого каталога без следования по симлинкам.
    /// Возвращает каталог-родитель и имя последнего компонента.
    ///
    /// Проверка и открытие не разделены, поэтому подмена каталога на симлинк
    /// между шагами приводит к отказу, а не к выходу за корень. Каждый шаг
    /// дополнительно проверяется на точку монтирования и защищённые каталоги.
    fn walk_parent(
        &self,
        index: usize,
        dir: &Dir,
        rel: &Path,
    ) -> Result<(Dir, std::ffi::OsString)> {
        let comps: Vec<_> = rel
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        if comps.is_empty() {
            return Err(IdcError::InvalidArgs("path is empty".into()));
        }
        let what = rel.display().to_string();
        let mut cur = dir.try_clone().map_err(|e| IdcError::Io(e.to_string()))?;
        for comp in &comps[..comps.len() - 1] {
            let name = comp.as_os_str();
            let mut o = OpenOptions::new();
            o.read(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                o.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK);
            }
            #[cfg(windows)]
            {
                use cap_std::fs::OpenOptionsExt;
                // FILE_FLAG_BACKUP_SEMANTICS (без него каталог не открыть) | FILE_FLAG_OPEN_REPARSE_POINT
                o.custom_flags(0x0220_0000);
            }
            let f = cur
                .open_with(name, &o)
                .map_err(|e| classify(&e, &what, true))?;
            #[cfg(windows)]
            {
                let meta = f.metadata().map_err(|e| classify(&e, &what, true))?;
                if is_reparse(&meta) || !meta.is_dir() {
                    return Err(denied(format!("{what} goes through a link")));
                }
            }
            cur = Dir::from_std_file(f.into_std());
            self.verify_dir(index, &cur, &what)?;
        }
        Ok((cur, comps[comps.len() - 1].as_os_str().to_os_string()))
    }

    /// Добавляет флаги «не следовать по симлинкам» и «не блокироваться».
    ///
    /// `custom_flags` в cap-primitives заменяет, а не складывает значение, поэтому
    /// флаги вызывающего кода здесь теряются: безопасность важнее.
    fn no_follow_flags(o: &mut OpenOptions, directory: bool) {
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            let mut flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
            if directory {
                flags |= libc::O_DIRECTORY;
            }
            o.custom_flags(flags);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt;
            // FILE_FLAG_OPEN_REPARSE_POINT; каталогу нужен ещё FILE_FLAG_BACKUP_SEMANTICS
            o.custom_flags(if directory { 0x0220_0000 } else { 0x0020_0000 });
        }
    }

    /// Открывает файл относительно корня и проверяет, что это обычный файл.
    pub fn open_file(
        &self,
        index: usize,
        rel: &Path,
        opts: &OpenOptions,
    ) -> Result<(File, Metadata)> {
        let dir = self.dir(index);
        let what = rel.display().to_string();
        let file = if self.allow_symlinks {
            // Доверенный профиль: симлинки внутри корня разрешены, выход за корень
            // блокируется самим открытием относительно Dir (RESOLVE_BENEATH).
            // O_NONBLOCK: открытие FIFO на чтение иначе зависнет до появления писателя.
            let mut owned = opts.clone();
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                owned.custom_flags(libc::O_NONBLOCK);
            }
            self.verify_chain(index, rel)?;
            dir.open_with(rel, &owned)
                .map_err(|e| classify(&e, &what, false))?
        } else {
            // Ограниченный профиль: пошаговое открытие без следования по симлинкам.
            let (parent, name) = self.walk_parent(index, dir, rel)?;
            let mut o = opts.clone();
            Self::no_follow_flags(&mut o, false);
            parent
                .open_with(&name, &o)
                .map_err(|e| classify(&e, &what, true))?
        };
        self.validate_open_file(file, &what)
    }

    /// Читает один компонент относительно уже проверенного и заблокированного родителя.
    pub fn open_file_in_parent(
        &self,
        parent: &Dir,
        name: &std::ffi::OsStr,
    ) -> Result<(File, Metadata)> {
        if !matches!(Path::new(name).components().next(),
            Some(Component::Normal(component)) if component == name
        ) {
            return Err(denied("expected a single file name"));
        }

        let what = name.to_string_lossy();
        let mut opts = OpenOptions::new();
        opts.read(true);
        if self.allow_symlinks {
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NONBLOCK);
            }
        } else {
            Self::no_follow_flags(&mut opts, false);
        }
        let file = parent
            .open_with(name, &opts)
            .map_err(|e| classify(&e, &what, !self.allow_symlinks))?;
        self.validate_open_file(file, &what)
    }

    fn validate_open_file(&self, file: File, what: &str) -> Result<(File, Metadata)> {
        let meta = file
            .metadata()
            .map_err(|e| IdcError::Io(format!("{what}: {e}")))?;
        if !meta.is_file() {
            return Err(IdcError::Unsupported(format!(
                "{what} is not a regular file"
            )));
        }
        self.verify_file(&file, &meta, what)?;
        Ok((file, meta))
    }

    /// Открывает каталог-родитель и возвращает имя последнего компонента.
    ///
    /// Нужен для атомарной записи и переименования: родитель открывается один раз,
    /// поэтому подмена каталога на симлинк после открытия уже не влияет на операцию.
    pub fn open_parent(&self, index: usize, rel: &Path) -> Result<(Dir, std::ffi::OsString)> {
        let dir = self.dir(index);
        let what = rel.display().to_string();
        let comps: Vec<_> = rel
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        let Some(last) = comps.last() else {
            return Err(IdcError::InvalidArgs("path is empty".into()));
        };
        let name = last.as_os_str().to_os_string();
        if comps.len() == 1 {
            let parent = dir
                .try_clone()
                .map_err(|e| IdcError::Io(format!("{what}: {e}")))?;
            self.verify_dir(index, &parent, &what)?;
            return Ok((parent, name));
        }
        let parent_rel: PathBuf = comps[..comps.len() - 1].iter().collect();
        if self.allow_symlinks {
            self.verify_chain(index, rel)?;
            let parent = dir
                .open_dir(&parent_rel)
                .map_err(|e| classify(&e, &what, false))?;
            self.verify_dir(index, &parent, &what)?;
            Ok((parent, name))
        } else {
            self.walk_parent(index, dir, rel)
        }
    }

    /// Метаданные пути. В ограниченном профиле симлинк не разыменовывается.
    pub fn metadata(&self, index: usize, rel: &Path) -> Result<Metadata> {
        let dir = self.dir(index);
        let what = rel.display().to_string();
        // Сам корень: метаданные дескриптора корня.
        let is_root =
            rel.as_os_str().is_empty() || rel.components().all(|c| matches!(c, Component::CurDir));
        if is_root {
            return dir
                .dir_metadata()
                .map_err(|e| IdcError::Io(format!("{what}: {e}")));
        }
        if self.allow_symlinks {
            self.verify_chain(index, rel)?;
            return dir.metadata(rel).map_err(|e| classify(&e, &what, false));
        }
        let (parent, name) = self.walk_parent(index, dir, rel)?;
        let mut o = OpenOptions::new();
        o.read(true);
        // На Windows каталог открывается только с флагом каталога; файлу он не мешает.
        Self::no_follow_flags(&mut o, cfg!(windows));
        let f = parent
            .open_with(&name, &o)
            .map_err(|e| classify(&e, &what, true))?;
        let meta = f
            .metadata()
            .map_err(|e| IdcError::Io(format!("{what}: {e}")))?;
        #[cfg(windows)]
        if is_reparse(&meta) {
            return Err(denied(format!("{what} is a link")));
        }
        if meta.is_file() && names_of(&f, &meta) > 1 {
            return Err(denied(format!(
                "{what} has hard links; not allowed in the restricted profile"
            )));
        }
        Ok(meta)
    }

    pub fn open_dir(&self, index: usize, rel: &Path) -> Result<Dir> {
        let dir = self.dir(index);
        let what = rel.display().to_string();
        // Сам корень: обходить нечего, возвращаем копию дескриптора корня.
        let is_root =
            rel.as_os_str().is_empty() || rel.components().all(|c| matches!(c, Component::CurDir));
        if is_root {
            return dir
                .try_clone()
                .map_err(|e| IdcError::Io(format!("{what}: {e}")));
        }
        if self.allow_symlinks {
            self.verify_chain(index, rel)?;
            let opened = dir.open_dir(rel).map_err(|e| classify(&e, &what, false))?;
            self.verify_dir(index, &opened, &what)?;
            return Ok(opened);
        }
        let (parent, name) = self.walk_parent(index, dir, rel)?;
        let mut o = OpenOptions::new();
        o.read(true);
        Self::no_follow_flags(&mut o, true);
        let f = parent
            .open_with(&name, &o)
            .map_err(|e| classify(&e, &what, true))?;
        // На Windows открыта сама ссылка, а чтение каталога ушло бы по ней: проверяем открытый объект.
        #[cfg(windows)]
        {
            let meta = f.metadata().map_err(|e| classify(&e, &what, true))?;
            if is_reparse(&meta) || !meta.is_dir() {
                return Err(denied(format!("{what} is a link or not a folder")));
            }
        }
        let opened = Dir::from_std_file(f.into_std());
        self.verify_dir(index, &opened, &what)?;
        Ok(opened)
    }
}

/// Канонический путь корня. На Windows `canonicalize` даёт форму `\\?\C:\...`,
/// а пути от клиентов приходят как `C:\...`: приводим к обычной форме (C206).
pub fn canonical(p: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(p).map(normal_path)
}

fn normal_path(c: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = c.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    c
}

/// Относительный путь `p` внутри `root` или None. На Windows сравнение без учёта
/// регистра (как в самой файловой системе), на Unix — точное по компонентам.
fn strip_root(p: &Path, root: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut a = p.components();
        for r in root.components() {
            let x = a.next()?;
            if !x.as_os_str().eq_ignore_ascii_case(r.as_os_str())
                && x.as_os_str().to_string_lossy().to_lowercase()
                    != r.as_os_str().to_string_lossy().to_lowercase()
            {
                return None;
            }
        }
        Some(a.as_path().to_path_buf())
    }
    #[cfg(not(windows))]
    {
        p.strip_prefix(root).ok().map(Path::to_path_buf)
    }
}

#[cfg(test)]
mod windows_names {
    #[test]
    fn a_second_name_of_a_file_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "x").unwrap();
        let root = super::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let count = || {
            let f = root.open("a").unwrap();
            let meta = f.metadata().unwrap();
            super::names_of(&f, &meta)
        };
        assert_eq!(count(), 1);
        std::fs::hard_link(dir.path().join("a"), dir.path().join("b")).unwrap();
        assert_eq!(count(), 2);
    }
    #[test]
    fn only_names_windows_keeps_as_they_are() {
        for ok in [
            "a.txt",
            ".gitignore",
            "console.log",
            "com",
            "com10",
            "файл",
            "a b",
        ] {
            assert!(super::windows_name_ok(ok), "{ok}");
        }
        for bad in [
            "a.txt:s", "a.", "a ", "NUL", "nul.txt", "Com1.log", "CONIN$", "lpt9",
        ] {
            assert!(!super::windows_name_ok(bad), "{bad}");
        }
    }
}
