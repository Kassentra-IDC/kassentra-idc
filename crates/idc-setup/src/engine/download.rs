use super::*;
#[cfg(unix)]
pub const ADB: &str = "https://dl.google.com/android/repository/platform-tools_r37.0.4-linux.zip";
#[cfg(unix)]
pub const SIZE: u64 = 9562182;
#[cfg(unix)]
pub const FILES: [&str; 3] = ["adb", "NOTICE.txt", "source.properties"];
#[cfg(unix)]
const DIGESTS: (&str, &str) = (
    "ea47cb02c83c6194957d618fe62c3d68bccd7f38",
    "dc3b78d8707b2163a510bc6a4715315e7735df71282d5112544fceeb96ad9ec8",
);
#[cfg(windows)]
const DIGESTS: (&str, &str) = (
    "1f41bf0a29e264e62226a9800c7e5b7c0f2b39e8",
    "03970b47fa3fa4115287c1ed1a47226bbee4d7af467abf42b31ddcdbac02722a",
);
#[cfg(windows)]
pub const ADB: &str = "https://dl.google.com/android/repository/platform-tools_r37.0.4-win.zip";
#[cfg(windows)]
pub const SIZE: u64 = 8186951;
#[cfg(windows)]
pub const FILES: [&str; 5] = [
    "adb.exe",
    "AdbWinApi.dll",
    "AdbWinUsbApi.dll",
    "NOTICE.txt",
    "source.properties",
];
pub fn member(s: &str) -> Option<&str> {
    s.strip_prefix("platform-tools/")
        .filter(|n| FILES.contains(n))
}

pub fn sha1(bytes: &[u8]) -> String {
    let mut data = bytes.to_vec();
    data.push(128);
    while data.len() % 64 != 56 {
        data.push(0)
    }
    data.extend_from_slice(&(bytes.len() as u64 * 8).to_be_bytes());
    let mut h = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, b) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*b)
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1)
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, x) in w.into_iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5a827999),
                20..40 => (b ^ c ^ d, 0x6ed9eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(x);
            [e, d, c, b, a] = [d, c, b.rotate_left(30), a, t];
        }
        for (v, n) in h.iter_mut().zip([a, b, c, d, e]) {
            *v = v.wrapping_add(n)
        }
    }
    pairing::hex(&h.map(u32::to_be_bytes).concat())
}

pub async fn adb(job: &Job, dir: &Path) -> Result<()> {
    #[cfg(test)]
    if let Some(path) = std::env::var_os("IDC_TEST_ADB_ARCHIVE") {
        return extract(&fs::read(path)?, dir);
    }
    let mut response = client(180)?
        .get(ADB)
        .send()
        .await
        .map_err(|_| Failure::from(Network).at("Загрузка ADB"))?;
    if !response.status().is_success() {
        return Err(Failure::exit(
            Network,
            "Загрузка ADB, HTTP",
            Some(response.status().as_u16().into()),
        ));
    }
    let mut data = Vec::with_capacity(SIZE as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| Network)? {
        job.check()?;
        data.extend_from_slice(&chunk);
        let done = data.len() as u64;
        if done > SIZE {
            return Err(Failure::from(Checksum).at("Проверка архива ADB"));
        }
        job.send(Event::Download {
            what: ComponentId::Adb,
            done,
            total: Some(SIZE),
        });
    }
    extract(&data, dir)
}
pub fn extract(data: &[u8], dir: &Path) -> Result<()> {
    if data.len() as u64 != SIZE || sha1(data) != DIGESTS.0 || hash(data) != DIGESTS.1 {
        return Err(Failure::from(Checksum).at("Проверка архива ADB"));
    }
    let mut zip = zip::ZipArchive::new(io::Cursor::new(data)).map_err(|_| Checksum)?;
    fs::create_dir(dir)?;
    for name in FILES {
        let mut file = zip
            .by_name(&format!("platform-tools/{name}"))
            .map_err(|_| Checksum)?;
        if !file.is_file() || member(&file.name().map_err(|_| Checksum)?) != Some(name) {
            return Err(Failure::from(Checksum).at("Проверка архива ADB"));
        }
        io::copy(&mut file, &mut fs::File::create_new(dir.join(name))?)?;
    }
    Ok(())
}

pub fn component(lib: &Path) -> Component {
    Component {
        id: ComponentId::Adb,
        required: false,
        size_bytes: Some(SIZE),
        source: Source::Url(ADB),
        needs_admin: false,
        installed: lib.join("platform-tools").join(FILES[0]).is_file(),
    }
}
pub struct SavedFile {
    path: PathBuf,
    data: Option<Vec<u8>>,
    #[cfg(unix)]
    permissions: Option<fs::Permissions>,
}
impl SavedFile {
    fn read(path: PathBuf) -> Result<Self> {
        reject_link(&path)?;
        let data = if path.try_exists()? {
            Some(fs::read(&path)?)
        } else {
            None
        };
        #[cfg(unix)]
        let permissions = if data.is_some() {
            Some(fs::metadata(&path)?.permissions())
        } else {
            None
        };
        Ok(Self {
            path,
            data,
            #[cfg(unix)]
            permissions,
        })
    }
    fn restore(self) -> Result<()> {
        if let Some(bytes) = self.data {
            replace(&self.path, &bytes)?;
            #[cfg(unix)]
            if let Some(mode) = self.permissions {
                fs::set_permissions(&self.path, mode)?;
            }
        } else {
            remove(self.path)?;
        }
        Ok(())
    }
}
pub fn restore(saved: Vec<SavedFile>) -> Result<()> {
    for file in saved {
        file.restore()?;
    }
    Ok(())
}
/// The service looks for adb once, when it starts: the files must already be in place.
pub fn place_adb(j: &mut Job, tmp: &Path) -> Result<()> {
    if tmp.join("adb").is_dir() {
        let dir = j.lib.join("platform-tools");
        platform::private_dir_checked(&dir)?;
        let mut saved = Vec::new();
        for name in FILES {
            saved.push(SavedFile::read(dir.join(name))?);
        }
        #[cfg(unix)]
        saved.push(SavedFile::read(j.lib.join("adb-installed"))?);
        let update = (|| {
            for name in FILES {
                j.check()?;
                replace(&dir.join(name), &fs::read(tmp.join("adb").join(name))?)?;
            }
            #[cfg(unix)]
            super::linux::executable(&dir.join("adb"))?;
            replace(&j.lib.join("adb-installed"), b"1")
        })();
        #[cfg(unix)]
        {
            j.adb_backup = saved;
        }
        #[cfg(windows)]
        if update.is_err() {
            restore(saved)?;
        }
        update?;
    }
    Ok(())
}

pub fn uninstall(j: &Job) -> Result<()> {
    let dir = j.lib.join("platform-tools");
    if !j.changed && j.lib.join("adb-installed").is_file() {
        for name in FILES {
            remove(dir.join(name))?
        }
        remove(j.lib.join("adb-installed"))?;
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}
