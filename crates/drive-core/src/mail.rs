//! Reads an mbox file, which is how Gmail exports mail, as one file per email.

use std::{
    collections::HashSet,
    fs::File,
    io::{BufRead, BufReader, Result as IoResult},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use mail_parser::{Message, MessageParser};

use crate::{
    client::{Change, Files, Index, Source, Unreadable},
    keywords,
};

/// Whether this is an mbox file, going by its name.
pub fn is_mailbox(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("mbox"))
}

/// The emails in an mbox file, as changes for [`crate::client::Client::apply`]. Leaves out
/// those that are in the drive already, so importing a newer export adds only what is new.
pub struct Mailbox {
    path: PathBuf,
    messages: Messages<BufReader<File>>,
    into: String,
    /// Names in the drive before this import.
    existing: HashSet<String>,
    /// Names given in this import.
    given: HashSet<String>,
    pub added: usize,
    pub known: usize,
}

impl Mailbox {
    /// Emails get a name like `into/2024/2024-03-05 Asha - Meeting notes [1a2b3c4d].eml`.
    pub fn open(path: &Path, into: &str, files: &Files) -> Result<Self> {
        let mut input = BufReader::new(File::open(path).with_context(|| Unreadable::new(path))?);
        let start = input.fill_buf().with_context(|| Unreadable::new(path))?;
        ensure!(
            start.is_empty() || start.starts_with(b"From "),
            "{} is not a mailbox",
            path.display()
        );
        let inside = |name: &&String| name.strip_prefix(into).is_some_and(|n| n.starts_with('/'));
        Ok(Self {
            path: path.into(),
            messages: Messages::new(input),
            into: into.into(),
            existing: files.keys().filter(inside).cloned().collect(),
            given: HashSet::new(),
            added: 0,
            known: 0,
        })
    }
}

impl Iterator for &mut Mailbox {
    type Item = Result<Change>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let message = match self.messages.read() {
                Ok(message) => message?,
                Err(e) => return Some(Err(e).with_context(|| Unreadable::new(&self.path))),
            };
            let mail = MessageParser::default().parse(&message[..]);
            let id = mail.as_ref().and_then(Message::message_id);
            // Not of the whole email: an export also contains its labels, and those change.
            let mut name = name(mail.as_ref(), id.map_or(&message[..], str::as_bytes));
            if self.given.contains(&name) {
                // Anyone can send an email with the ID of another one. Keep both.
                name = self::name(mail.as_ref(), &message);
            }
            let name = format!("{}/{name}", self.into);
            let new = self.given.insert(name[self.into.len() + 1..].into());
            if !new || self.existing.contains(&name) {
                self.known += 1;
                continue;
            }
            self.added += 1;
            return Some(Ok(Change::Put {
                keywords: keywords::of_file(Path::new(&name), &message),
                name,
                from: Source::Memory(message),
                index: Index::Device,
                keep_old: true,
            }));
        }
    }
}

/// `identity` tells emails apart that look the same.
fn name(mail: Option<&Message>, identity: &[u8]) -> String {
    let from = mail.and_then(|m| m.from()).and_then(|from| from.first());
    let from = from.and_then(|a| a.name().or(a.address()));
    let from = short(from.unwrap_or("unknown"), 40);
    let subject = short(mail.and_then(|m| m.subject()).unwrap_or_default(), 80);
    let subject = if subject.is_empty() {
        "no subject"
    } else {
        &subject
    };
    let id = hex::encode(&blake3::hash(identity).as_bytes()[..4]);
    match mail.and_then(|m| m.date()) {
        Some(d) => format!(
            "{:04}/{:04}-{:02}-{:02} {from} - {subject} [{id}].eml",
            d.year, d.year, d.month, d.day
        ),
        None => format!("no date/{from} - {subject} [{id}].eml"),
    }
}

/// One line without characters that can't be in a file name.
fn short(text: &str, max: usize) -> String {
    let bad = |c: char| c.is_control() || r#"/\:*?"<>|"#.contains(c);
    let words = text.split(|c| bad(c) || c.is_whitespace());
    let line = Vec::from_iter(words.filter(|w| !w.is_empty())).join(" ");
    let line: String = line.chars().take(max).collect();
    line.trim_end().into()
}

/// `mail_parser` can read these too, but it ends an email at every line that starts with
/// `From `, and drops the line. Not every program escapes those.
struct Messages<R> {
    input: R,
    /// A line that was read too early.
    ahead: Vec<u8>,
    started: bool,
}

impl<R: BufRead> Messages<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            ahead: Vec::new(),
            started: false,
        }
    }

    /// None at the end, and after an error.
    fn read(&mut self) -> IoResult<Option<Vec<u8>>> {
        let mut result = self.read_one();
        match &mut result {
            // The empty line before the next email isn't part of this one.
            Ok(Some(message)) => {
                for end in [&b"\n\r\n"[..], b"\n\n"] {
                    if message.ends_with(end) {
                        message.truncate(message.len() + 1 - end.len());
                        break;
                    }
                }
            }
            _ => self.started = false,
        }
        result
    }

    fn read_one(&mut self) -> IoResult<Option<Vec<u8>>> {
        let mut message = Vec::new();
        loop {
            let mut line = std::mem::take(&mut self.ahead);
            if line.is_empty() {
                self.input.read_until(b'\n', &mut line)?;
            }
            if line.is_empty() {
                let last = std::mem::take(&mut self.started);
                return Ok(last.then_some(message));
            }
            if is_separator(&line) {
                self.input.read_until(b'\n', &mut self.ahead)?;
                if is_header(&self.ahead) {
                    if std::mem::replace(&mut self.started, true) {
                        return Ok(Some(message));
                    }
                    continue;
                }
            }
            let quotes = line.iter().take_while(|&&c| c == b'>').count();
            let escaped = quotes > 0 && line[quotes..].starts_with(b"From ");
            message.extend_from_slice(&line[usize::from(escaped)..]);
        }
    }
}

/// Like `From 1234@xxx Tue Mar 05 10:20:30 +0000 2024`.
fn is_separator(line: &[u8]) -> bool {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let Some(rest) = line.strip_prefix(b"From ") else {
        return false;
    };
    let rest = String::from_utf8_lossy(rest);
    let mut words = rest.split_whitespace();
    words.any(|w| DAYS.contains(&w))
        && words.any(|w| w.len() >= 4 && w.contains(':') && !w.contains(char::is_alphabetic))
}

/// Like `Subject: hello`.
fn is_header(line: &[u8]) -> bool {
    let end = line.iter().position(|&c| c == b':').unwrap_or(0);
    end > 0 && line[..end].iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<String> {
        let mut messages = Messages::new(text.as_bytes());
        let next = || messages.read().unwrap();
        let all = std::iter::from_fn(next).map(|m| String::from_utf8(m).unwrap());
        all.collect()
    }

    #[test]
    fn only_real_separators_split() {
        let line = "From 17@xxx Tue Mar 05 10:20:30 +0000 2024";
        let mails = [
            "Subject: a\n\nFrom here on\nFrom Tue 10:30 we meet\nit: works\n",
            "Subject: b\n\nFrom 17@xxx Tue Mar 05 10:20:30 +0000 2024\nno header\n",
            "Subject: c\n\n",
        ];
        let text = mails.map(|m| format!("{line}\n{m}\n")).concat();
        // The second line of the first email looks like a separator, and the third one like a
        // header. Nobody can tell that from the start of an email, but nothing is lost.
        assert_eq!(read(&text).len(), 4);
        let text = text.replace("From Tue", "From tue");
        assert_eq!(
            read(&text),
            mails.map(|m| m.replace("From Tue", "From tue"))
        );
        assert_eq!(read(&text.replace('\n', "\r\n"))[2], "Subject: c\r\n\r\n");

        let quoted = format!("{line}\nSubject: d\n\n>From x\n>>From y\n> From z\n>\n");
        assert_eq!(
            read(&quoted),
            ["Subject: d\n\nFrom x\n>From y\n> From z\n>\n"]
        );
        assert!(read("").is_empty());
        assert!(read("junk\n").is_empty());
    }

    #[test]
    fn names_say_who_what_and_when() {
        let named = |text: &str| {
            let mail = MessageParser::default().parse(text.as_bytes()).unwrap();
            name(Some(&mail), b"id")
        };
        let mail = "From: Asha Rao <asha@example.com>\nDate: Tue, 5 Mar 2024 10:20:30 +0530\n";
        assert_eq!(
            named(&format!("{mail}Subject: Re: a/b\\..\n\nhi")),
            "2024/2024-03-05 Asha Rao - Re a b .. [23c7cdb1].eml"
        );
        assert_eq!(
            named("Subject: =?UTF-8?B?4KSo4KSu4KS44KWN4KSk4KWH?=\nFrom: a@b.c\n\nhi"),
            "no date/a@b.c - नमस्ते [23c7cdb1].eml"
        );
        assert_eq!(
            name(None, b"id"),
            "no date/unknown - no subject [23c7cdb1].eml"
        );
    }
}
