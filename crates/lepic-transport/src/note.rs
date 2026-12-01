// SPDX-License-Identifier: Apache-2.0
//! The short note a receiver gives with a refused payment (ADR 0072 §2): the one rule for its
//! length and its characters, kept by value so that a refusal that carries it stays `Copy`.

use core::fmt;

/// The longest note, in UTF-8 bytes.
pub const MAX_NOTE_LEN: usize = 120;

/// A note for the payer of a refused payment: at most [`MAX_NOTE_LEN`] bytes of UTF-8, without
/// control characters, bidirectional controls or invisible format characters, and without
/// leading or trailing whitespace, never empty.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Note {
    bytes: [u8; MAX_NOTE_LEN],
    len: u8,
}

impl Note {
    /// `text` as a note: its control and hidden characters ([`is_hidden`]) dropped, its ends
    /// trimmed, and cut at the last character boundary at or under [`MAX_NOTE_LEN`] bytes.
    /// `None` when nothing is left.
    pub fn new(text: &str) -> Option<Self> {
        let mut bytes = [0; MAX_NOTE_LEN];
        let mut len: usize = 0;
        let mut buffer = [0; 4];
        for character in text
            .chars()
            .filter(|character| !character.is_control() && !is_hidden(*character))
        {
            // Whitespace left at the start once hidden characters before it are dropped.
            if len == 0 && character.is_whitespace() {
                continue;
            }
            let encoded = character.encode_utf8(&mut buffer).as_bytes();
            let Some(end) = len.checked_add(encoded.len()) else {
                break;
            };
            let Some(slot) = bytes.get_mut(len..end) else {
                break;
            };
            slot.copy_from_slice(encoded);
            len = end;
        }
        let kept = core::str::from_utf8(bytes.get(..len)?).ok()?.trim_end();
        let len = kept.len();
        if len == 0 {
            return None;
        }
        Some(Self {
            bytes,
            len: u8::try_from(len).ok()?,
        })
    }

    /// The note's text.
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

/// Whether `character` is one a note drops for changing how the text around it shows while
/// showing nothing itself: the bidirectional embeddings, overrides and isolates (U+202A to
/// U+202E, U+2066 to U+2069), the zero-width and directional marks (U+200B to U+200F), the
/// word joiner (U+2060) and the byte order mark (U+FEFF).
fn is_hidden(character: char) -> bool {
    matches!(
        character,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

impl fmt::Debug for Note {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), formatter)
    }
}

impl fmt::Display for Note {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    // Tests may unwrap and panic (docs/rules.md).
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[test]
    fn keeps_a_short_note() {
        assert_eq!(
            Note::new("  wrong amount ").unwrap().as_str(),
            "wrong amount"
        );
    }

    #[test]
    fn drops_control_characters() {
        assert_eq!(
            Note::new("wrong\n amount\u{7}\u{1b}[31m").unwrap().as_str(),
            "wrong amount[31m"
        );
    }

    #[test]
    fn drops_bidirectional_and_invisible_format_characters() {
        assert_eq!(
            Note::new("\u{FEFF} \u{202E}wrong\u{200B} amount\u{2066}\u{2069}\u{2060}\u{200F}")
                .unwrap()
                .as_str(),
            "wrong amount"
        );
        assert_eq!(Note::new("\u{202A}\u{202D}\u{200E} \u{FEFF}"), None);
    }

    #[test]
    fn an_empty_note_is_none() {
        assert_eq!(Note::new(""), None);
        assert_eq!(Note::new(" \n\t\r "), None);
    }

    #[test]
    fn cuts_at_a_char_boundary() {
        // 119 bytes of ASCII, then a two-byte character that would end at byte 121.
        let text = format!("{}é tail", "a".repeat(119));
        let note = Note::new(&text).unwrap();
        assert_eq!(note.as_str(), "a".repeat(119));
        let text = "€".repeat(50);
        let note = Note::new(&text).unwrap();
        assert_eq!(note.as_str().len(), 120);
        assert_eq!(note.as_str(), "€".repeat(40));
    }
}
