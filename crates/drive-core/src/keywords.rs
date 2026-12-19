//! Turns a file into the set of words it can be found by.

use std::{collections::BTreeSet, path::Path};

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

pub fn of_text(text: &str) -> BTreeSet<String> {
    let lower = text.to_lowercase();
    lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| LENGTHS.contains(&w.chars().count()))
        .filter(|w| !STOP_WORDS.split_whitespace().any(|s| s == *w))
        .map(str::to_owned)
        .collect()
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
    fn email_uses_decoded_subject_and_body_only() {
        let mail = b"From: hidden@example.com\r\nSubject: =?utf-8?Q?Gas_Contract?=\r\n\
            Content-Transfer-Encoding: base64\r\n\r\ncGlwZWxpbmUgY2Fw\r\n";
        assert_eq!(words("m.eml", mail), ["cap", "contract", "gas", "pipeline"]);
    }
}
