//! Проверка фирменного шрифта: все ли знаки, которые рисует мастер, в нём есть.
//!
//! Свой простой разбор таблицы cmap: лишних крейтов не нужно.

/// Есть ли в шрифте глиф для символа.
pub fn has_glyph(font: &[u8], ch: char) -> bool {
    let codepoint = ch as u32;
    match cmap(font) {
        Some(Cmap::Format4(data)) => format4_has(data, codepoint),
        Some(Cmap::Format12(data)) => format12_has(data, codepoint),
        None => false,
    }
}

enum Cmap<'a> {
    Format4(&'a [u8]),
    Format12(&'a [u8]),
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Находит подходящую таблицу cmap.
fn cmap(font: &[u8]) -> Option<Cmap<'_>> {
    let num_tables = u16_at(font, 4)? as usize;
    let mut cmap_offset = None;
    for index in 0..num_tables {
        let record = 12 + index * 16;
        let tag = font.get(record..record + 4)?;
        if tag == b"cmap" {
            cmap_offset = Some(u32_at(font, record + 8)? as usize);
            break;
        }
    }
    let cmap_offset = cmap_offset?;
    let count = u16_at(font, cmap_offset + 2)? as usize;
    let mut best: Option<(u8, usize)> = None;
    for index in 0..count {
        let record = cmap_offset + 4 + index * 8;
        let platform = u16_at(font, record)?;
        let encoding = u16_at(font, record + 2)?;
        // смещение подтаблицы отсчитывается от начала таблицы cmap
        let offset = cmap_offset + u32_at(font, record + 4)? as usize;
        let score = match (platform, encoding) {
            (3, 10) => 3,
            (0, _) => 2,
            (3, 1) => 1,
            _ => 0,
        };
        if score == 0 {
            continue;
        }
        if best.map(|(current, _)| score > current).unwrap_or(true) {
            best = Some((score, offset));
        }
    }
    let (_, offset) = best?;
    let format = u16_at(font, offset)?;
    let data = font.get(offset..)?;
    match format {
        4 => Some(Cmap::Format4(data)),
        12 => Some(Cmap::Format12(data)),
        _ => None,
    }
}

/// Формат 4: диапазоны кодов.
fn format4_has(data: &[u8], codepoint: u32) -> bool {
    let seg_count = match u16_at(data, 6) {
        Some(value) => value as usize / 2,
        None => return false,
    };
    let end_offset = 14;
    let start_offset = end_offset + seg_count * 2 + 2;
    let delta_offset = start_offset + seg_count * 2;
    let range_offset = delta_offset + seg_count * 2;
    for index in 0..seg_count {
        let end = match u16_at(data, end_offset + index * 2) {
            Some(value) => value as u32,
            None => return false,
        };
        if codepoint > end {
            continue;
        }
        let start = match u16_at(data, start_offset + index * 2) {
            Some(value) => value as u32,
            None => return false,
        };
        if codepoint < start {
            return false;
        }
        let delta = match u16_at(data, delta_offset + index * 2) {
            Some(value) => value,
            None => return false,
        };
        let range = match u16_at(data, range_offset + index * 2) {
            Some(value) => value,
            None => return false,
        };
        if range == 0 {
            return (codepoint as u16).wrapping_add(delta) != 0;
        }
        let glyph_index =
            range_offset + index * 2 + range as usize + 2 * (codepoint - start) as usize;
        return u16_at(data, glyph_index)
            .map(|glyph| glyph != 0)
            .unwrap_or(false);
    }
    false
}

/// Формат 12: группы кодов.
fn format12_has(data: &[u8], codepoint: u32) -> bool {
    let groups = match u32_at(data, 12) {
        Some(value) => value as usize,
        None => return false,
    };
    for index in 0..groups {
        let offset = 16 + index * 12;
        let start = match u32_at(data, offset) {
            Some(value) => value,
            None => return false,
        };
        let end = match u32_at(data, offset + 4) {
            Some(value) => value,
            None => return false,
        };
        if codepoint < start {
            return false;
        }
        if codepoint <= end {
            let first_glyph = match u32_at(data, offset + 8) {
                Some(value) => value,
                None => return false,
            };
            return first_glyph + (codepoint - start) != 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::strings::{Lang, ALL};
    use crate::ui::theme::{FONT_BOLD, FONT_HEBREW, FONT_SEMIBOLD};

    /// Знаки, которые мастер рисует мимо строковых таблиц.
    const EXTRA: &str = "https:///?%.-_()[]{}0123456789TabEnterEscRUEN·—«»";

    #[test]
    fn fonts_cover_every_text() {
        for lang in Lang::ALL {
            for msg in ALL {
                for ch in crate::ui::strings::t(*msg, lang).chars() {
                    assert!(
                        has_glyph(FONT_SEMIBOLD, ch) || has_glyph(FONT_HEBREW, ch),
                        "в обычном шрифте нет знака {:?} (язык {:?}, текст {:?})",
                        ch,
                        lang,
                        *msg
                    );
                    assert!(
                        has_glyph(FONT_BOLD, ch) || has_glyph(FONT_HEBREW, ch),
                        "в жирном шрифте нет знака {:?} (язык {:?}, текст {:?})",
                        ch,
                        lang,
                        *msg
                    );
                }
            }
        }
    }

    #[test]
    fn fonts_cover_language_names() {
        for lang in Lang::selectable() {
            for ch in lang.native_name().chars() {
                assert!(
                    has_glyph(FONT_SEMIBOLD, ch) || has_glyph(FONT_HEBREW, ch),
                    "в обычном шрифте нет знака {:?} в названии {lang:?}",
                    ch
                );
                assert!(
                    has_glyph(FONT_BOLD, ch) || has_glyph(FONT_HEBREW, ch),
                    "в жирном шрифте нет знака {:?} в названии {lang:?}",
                    ch
                );
            }
        }
    }

    #[test]
    fn fonts_cover_service_symbols() {
        for ch in EXTRA.chars() {
            assert!(
                has_glyph(FONT_SEMIBOLD, ch) || has_glyph(FONT_HEBREW, ch),
                "нет знака {ch:?}"
            );
            assert!(
                has_glyph(FONT_BOLD, ch) || has_glyph(FONT_HEBREW, ch),
                "нет знака {ch:?}"
            );
        }
    }
}
