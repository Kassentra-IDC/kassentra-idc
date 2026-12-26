//! Порядок показа справа налево для иврита без внешних зависимостей.
//!
//! egui рисует строку в порядке слева направо. Для иврита строка собирается
//! заново: слова идут в обратном порядке, ивритские участки разворачиваются,
//! а латиница, числа, адреса, пути, `{подстановки}` и команды остаются
//! слева направо.

/// Класс участка слова.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hebrew,
    Ltr,
    Neutral,
}

/// Буквы и знаки иврита.
fn is_hebrew(ch: char) -> bool {
    matches!(ch, '\u{0590}'..='\u{05FF}' | '\u{FB1D}'..='\u{FDFF}')
}

/// Знак, который переносится к краю слова в строке справа налево.
fn is_edge_neutral(ch: char) -> bool {
    matches!(
        ch,
        '.' | ','
            | ':'
            | ';'
            | '!'
            | '?'
            | '('
            | ')'
            | '['
            | ']'
            | '«'
            | '»'
            | '„'
            | '“'
            | '”'
            | '‘'
            | '’'
            | '"'
            | '\''
            | '…'
            | '—'
            | '–'
            | '·'
            | '״'
            | '׳'
    )
}

/// К какому участку относится знак.
fn kind_of(ch: char) -> Kind {
    if is_hebrew(ch) {
        Kind::Hebrew
    } else if ch.is_alphanumeric()
        || matches!(
            ch,
            '{' | '}'
                | '%'
                | '#'
                | '@'
                | '_'
                | '+'
                | '='
                | '~'
                | '&'
                | '*'
                | '$'
                | '/'
                | '\\'
                | '.'
        )
    {
        Kind::Ltr
    } else {
        Kind::Neutral
    }
}

/// Порядок участков внутри слова: если есть иврит, участки идут наоборот,
/// ивритские строки разворачиваются, латинские остаются как есть.
fn transform_core(core: &[char]) -> String {
    if !core.iter().any(|ch| is_hebrew(*ch)) {
        return core.iter().collect();
    }
    let mut runs: Vec<(Kind, String)> = Vec::new();
    for &ch in core {
        let kind = kind_of(ch);
        if let Some((last_kind, text)) = runs.last_mut() {
            if *last_kind == kind {
                text.push(ch);
                continue;
            }
        }
        runs.push((kind, ch.to_string()));
    }
    let mut out = String::new();
    for (kind, text) in runs.into_iter().rev() {
        match kind {
            // C393: egui 0.38 shapes Hebrew right to left itself (harfrust), so the letters stay in logical order
            // here; only the order of words and runs is turned.
            Kind::Hebrew => out.push_str(&text),
            Kind::Ltr | Kind::Neutral => out.push_str(&text),
        }
    }
    out
}

/// Одно слово: краевые знаки препинания переходят на левую сторону,
/// основа переставляется, если в ней есть иврит.
fn transform_word(word: &str) -> String {
    let mirror = |ch: &char| match ch {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '«' => '»',
        '»' => '«',
        _ => *ch,
    };
    let chars: Vec<char> = word.chars().collect();
    let mut start = 0;
    while start < chars.len() && is_edge_neutral(chars[start]) {
        start += 1;
    }
    let mut end = chars.len();
    while end > start && is_edge_neutral(chars[end - 1]) {
        end -= 1;
    }
    if start == end {
        return word.to_string();
    }
    let lead: String = chars[..start].iter().rev().map(mirror).collect();
    let trail: String = chars[end..].iter().rev().map(mirror).collect();
    let core = transform_core(&chars[start..end]);
    format!("{trail}{core}{lead}")
}

/// Строка в порядке показа для иврита; переводы строк сохраняются.
pub fn visual(text: &str) -> String {
    text.split('\n')
        .map(visual_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Одна строка: поля по краям остаются на месте, слова и пробелы между ними
/// переставляются наоборот.
fn visual_line(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    if !chars.iter().any(|ch| is_hebrew(*ch)) {
        return line.to_string();
    }
    let lead_len = chars.iter().take_while(|ch| ch.is_whitespace()).count();
    let trail_len = chars
        .iter()
        .rev()
        .take_while(|ch| ch.is_whitespace())
        .count();
    if lead_len + trail_len >= chars.len() {
        return line.to_string();
    }
    let lead: String = chars[..lead_len].iter().collect();
    let middle_end = chars.len() - trail_len;
    let trail: String = chars[middle_end..].iter().collect();
    let tokens: Vec<String> = chars[lead_len..middle_end]
        .chunk_by(|a, b| a.is_whitespace() == b.is_whitespace())
        .map(|part| part.iter().collect())
        .collect();
    let mut parts = Vec::new();
    // Соседние латинские слова образуют одно название (Kassentra IDC).
    let latin = |word: &str| {
        word.trim_matches(is_edge_neutral)
            .starts_with(|c: char| c.is_ascii_alphabetic())
            && !word.chars().any(is_hebrew)
    };
    let mut i = 0;
    while i < tokens.len() {
        let start = i;
        if latin(&tokens[i]) {
            while i + 2 < tokens.len() && latin(&tokens[i + 2]) {
                i += 2;
            }
        }
        parts.push(transform_word(&tokens[start..=i].concat()));
        if let Some(space) = tokens.get(i + 1) {
            parts.push(space.clone());
        }
        i += 2;
    }
    parts.reverse();
    format!("{lead}{}{trail}", parts.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hebrew_menu_and_mixed_labels() {
        assert_eq!(visual("עברית"), "עברית");
        assert_eq!(visual("הסרת Kassentra IDC?"), "?Kassentra IDC הסרת");
        assert_eq!(visual("מפתח (לא חובה)"), "(חובה לא) מפתח");
    }

    #[test]
    fn hebrew_sentence_moves_period_to_left() {
        assert_eq!(visual("הפעולה אינה זמינה."), ".זמינה אינה הפעולה");
    }

    #[test]
    fn mixed_line_keeps_url_number_and_moves_period() {
        let line = "נשלחו 3 קבצים אל https://example.org/files.";
        let shown = visual(line);
        assert_eq!(shown, ".https://example.org/files אל קבצים 3 נשלחו");
        assert!(shown.starts_with('.'));
        assert!(shown.contains("https://example.org/files"));
        assert!(shown.contains(" 3 "));
    }

    #[test]
    fn placeholder_path_and_command_stay_left_to_right() {
        let line = "פתח {url} והרץ /home/user/app --demo עכשיו.";
        let shown = visual(line);
        assert_eq!(shown, ".עכשיו --demo /home/user/app והרץ {url} פתח");
        assert!(shown.contains("{url}"));
        assert!(shown.contains("/home/user/app"));
        assert!(shown.contains("--demo"));
    }

    #[test]
    fn placeholder_with_colon_keeps_braces() {
        assert_eq!(visual("{server}: אושר"), "אושר :{server}");
    }

    #[test]
    fn decimal_number_stays_left_to_right() {
        assert_eq!(visual("גרסה 2.3"), "2.3 גרסה");
    }

    #[test]
    fn latin_only_line_is_unchanged() {
        assert_eq!(visual("https://example.org 42"), "https://example.org 42");
    }

    #[test]
    fn lines_keep_their_order() {
        assert_eq!(
            visual("שלום\nhttps://example.org"),
            "שלום\nhttps://example.org"
        );
    }
}
