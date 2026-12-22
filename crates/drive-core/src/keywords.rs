//! Turns a file into the set of words it can be found by.

use std::{collections::BTreeSet, path::Path};

use anyhow::{Result, ensure};
use icu_normalizer::ComposingNormalizerBorrowed;

const LENGTHS: std::ops::RangeInclusive<usize> = 3..=32;

/// Words too common to be worth finding.
const STOP_WORDS: &str = "about above after again all also and any are because been before being \
    below between both but can could did does doing down during each few for from further had has \
    have having her here hers him his how into its itself just more most myself nor not now off \
    once only other our ours out over own same she should some such than that the their theirs \
    them then there these they this those through too under until very was were what when where \
    which while who whom why will with would you your yours yourself";

fn extension(path: &Path) -> String {
    let extension = path.extension().unwrap_or_default();
    extension.to_string_lossy().to_lowercase()
}

/// Whether files of this type can be searched, so others need not be read.
pub fn supports(path: &Path) -> bool {
    matches!(extension(path).as_str(), "txt" | "md" | "eml")
}

/// Keywords of a plain text file or an email's subject and body. Other types have none.
pub fn of_file(path: &Path, bytes: &[u8]) -> BTreeSet<String> {
    match extension(path).as_str() {
        "txt" | "md" => of_text(&String::from_utf8_lossy(bytes)),
        "eml" => {
            let Some(mail) = mail_parser::MessageParser::default().parse(bytes) else {
                return BTreeSet::new();
            };
            let mut words = of_text(mail.subject().unwrap_or_default());
            for i in 0..mail.text_body_count() {
                words.extend(of_text(&mail.body_text(i).unwrap_or_default()));
            }
            words
        }
        _ => BTreeSet::new(),
    }
}

/// Something to find in the names and contents of files.
#[derive(Debug, PartialEq)]
pub struct Term {
    pub text: String,
    /// False for very short and very common words, which are only looked for in names.
    pub in_contents: bool,
}

/// What to look for when someone types `texts` into a search on their device.
pub fn terms<S: AsRef<str>>(texts: &[S]) -> Vec<Term> {
    let term = |text, in_contents| Term { text, in_contents };
    let mut terms = Vec::new();
    for piece in texts.iter().flat_map(|t| t.as_ref().split_whitespace()) {
        let words = of_text(piece);
        if words.is_empty() {
            terms.push(term(normal(piece), false));
        }
        terms.extend(words.into_iter().map(|word| term(word, true)));
    }
    terms
}

/// The words to look for on the server, split the same way as files are.
pub fn of_query<S: AsRef<str>>(texts: &[S]) -> Result<Vec<String>> {
    let words = Vec::from_iter(texts.iter().flat_map(|t| of_text(t.as_ref())));
    ensure!(!words.is_empty(), TOO_COMMON);
    Ok(words)
}

pub const TOO_COMMON: &str = "very short and very common words are only found in file names";

/// The same word can be spelled in several ways: an accent can be part of its letter or follow
/// it, and invisible characters only change how letters join or where lines break.
pub fn normal(text: &str) -> String {
    let text = ComposingNormalizerBorrowed::new_nfc().normalize(text);
    text.replace(['\u{ad}', '\u{200c}', '\u{200d}'], "")
        .to_lowercase()
}

pub fn of_text(text: &str) -> BTreeSet<String> {
    normal(text)
        .split(|c| !in_word(c))
        .filter(|w| long_enough(w))
        .filter(|w| !STOP_WORDS.split_whitespace().any(|s| s == *w))
        .map(str::to_owned)
        .collect()
}

/// Also true for the marks inside Indian words that aren't letters: the virama, which joins
/// two consonants (धर्म), and the nukta, a dot below a letter.
fn in_word(c: char) -> bool {
    let indian = matches!(c, '\u{900}'..='\u{d7f}') && matches!(c as u32 % 0x80, 0x3c | 0x4d);
    c.is_alphanumeric() || indian || matches!(c, '\u{300}'..='\u{36f}' | '\u{dca}')
}

/// Many whole words in Indian scripts have two characters, such as घर, "house".
fn long_enough(word: &str) -> bool {
    let indian = word.contains(|c| matches!(c, '\u{900}'..='\u{dff}'));
    LENGTHS.contains(&(word.chars().count() + usize::from(indian)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(name: &str, bytes: &[u8]) -> Vec<String> {
        of_file(Path::new(name), bytes).into_iter().collect()
    }

    #[test]
    fn text_is_lowercased_split_and_filtered() {
        let text = b"The Pipeline, the pipeline! El Ni\xc3\xb1o-2001 is at 5.";
        assert_eq!(words("a.TXT", text), ["2001", "ni\u{f1}o", "pipeline"]);
        assert!(words("a.jpg", text).is_empty());
    }

    #[test]
    fn indian_words_stay_whole() {
        let set = |words: &[&str]| BTreeSet::from_iter(words.iter().map(|w| w.to_string()));
        // Hindi and Marathi: joined letters, two-letter words, the full stop, and digits.
        let text = "हिन्दी, हिन्दू धर्म। पत्र शब्द घर है माझ्या शाळेत २०२६ एक॥";
        let all = [
            "हिन्दी",
            "हिन्दू",
            "धर्म",
            "पत्र",
            "शब्द",
            "घर",
            "है",
            "माझ्या",
            "शाळेत",
            "२०२६",
            "एक",
        ];
        assert_eq!(of_text(text), set(&all));
        // Tamil, Telugu, Bengali, Gujarati, Punjabi, Kannada, Malayalam, Odia, Sinhala.
        for word in [
            "தமிழ்",
            "తెలుగు",
            "বাংলা",
            "પત્ર",
            "ਪੰਜਾਬੀ",
            "ಕನ್ನಡ",
            "മലയാളം",
            "ଓଡ଼ିଆ",
            "සිංහල",
            "ශ්‍රී",
        ] {
            assert_eq!(of_text(word).len(), 1, "{word}");
        }
    }

    #[test]
    fn spellings_of_one_word_are_equal() {
        for (a, b) in [
            ("caf\u{e9}", "CAFE\u{301}"),      // accent in or after its letter
            ("\u{958}लम", "\u{915}\u{93c}लम"), // the same for a nukta
            ("शक्\u{200d}ति", "शक्ति"),          // told to join, or not
            ("pipe\u{ad}line", "pipeline"),    // may be broken here
        ] {
            assert_eq!(of_text(a), of_text(b), "{a}");
            assert_eq!(of_text(a).len(), 1, "{a}");
        }
    }

    #[test]
    fn queries_are_split_like_files() {
        assert_eq!(
            of_query(&["gas,oil", "The", "Gas"]).unwrap(),
            ["gas", "oil", "gas"]
        );
        assert!(of_query(&["the", "a"]).is_err());
        let found = terms(&["my CV", "plan.txt"]);
        let found = Vec::from_iter(found.iter().map(|t| (t.text.as_str(), t.in_contents)));
        assert_eq!(
            found,
            [("my", false), ("cv", false), ("plan", true), ("txt", true)]
        );
    }

    #[test]
    fn email_uses_decoded_subject_and_body_only() {
        let mail = b"From: hidden@example.com\r\nSubject: =?utf-8?Q?Gas_Contract?=\r\n\
            Content-Transfer-Encoding: base64\r\n\r\ncGlwZWxpbmUgY2Fw\r\n";
        assert_eq!(words("m.eml", mail), ["cap", "contract", "gas", "pipeline"]);
    }
}
