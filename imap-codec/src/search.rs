use std::collections::VecDeque;

use abnf_core::streaming::sp;
use imap_types::{
    command::CommandBody,
    core::{Charset, Vec1},
    search::SearchKey,
};
use nom::{
    branch::alt,
    bytes::streaming::{tag, tag_no_case},
    combinator::{map, map_opt, opt, value},
    multi::separated_list1,
    sequence::{separated_pair, tuple},
};

#[cfg(feature = "ext_condstore_qresync")]
use crate::extensions::condstore_qresync::search_modsequence;
use crate::{
    core::{astring, atom, charset, number},
    datetime::date,
    decode::{IMAPErrorKind, IMAPParseError, IMAPResult},
    fetch::header_fld_name,
    sequence::sequence_set,
};

/// The deepest tree of search keys the parser returns.
///
/// A parsed search is copied, compared and dropped recursively, on whatever
/// thread handles the command; a tree some 2,000 levels deep overflows a
/// 2 MiB stack in a debug build. A chain of `OR`s does not count by its
/// length (see [`search_key`]): 16,000 alternatives are 14 levels.
pub(crate) const MAX_SEARCH_KEY_DEPTH: usize = 64;

/// The most `NOT`s, `OR`s and parentheses that may be open at once: with
/// [`MAX_SEARCH_KEY_DEPTH`], what bounds the memory a search can take while
/// it is parsed. Thunderbird's `(OR (OR (OR a b) c) d)` opens two for each
/// further alternative.
pub(crate) const MAX_OPEN_SEARCH_KEYS: usize = 32_768;

/// `search = "SEARCH" [SP "CHARSET" SP charset] 1*(SP search-key)`
///
/// Note: CHARSET argument MUST be registered with IANA
///
/// errata id: 261
pub(crate) fn search(input: &[u8]) -> IMAPResult<&[u8], CommandBody> {
    let mut parser = tuple((
        tag_no_case(b"SEARCH"),
        opt(map(
            tuple((sp, tag_no_case(b"CHARSET"), sp, charset)),
            |(_, _, _, charset)| charset,
        )),
        sp,
        map(
            separated_list1(sp, search_key(MAX_SEARCH_KEY_DEPTH)),
            Vec1::unvalidated,
        ),
    ));

    let (remaining, (_, charset, _, criteria)) = parser(input)?;

    Ok((
        remaining,
        CommandBody::Search {
            charset,
            criteria,
            uid: false,
        },
    ))
}

/// ```abnf
/// search-key = "ALL" /
///              "ANSWERED" /
///              "BCC" SP astring /
///              "BEFORE" SP date /
///              "BODY" SP astring /
///              "CC" SP astring /
///              "DELETED" /
///              "FLAGGED" /
///              "FROM" SP astring /
///              "KEYWORD" SP flag-keyword /
///              "NEW" /
///              "OLD" /
///              "ON" SP date /
///              "RECENT" /
///              "SEEN" /
///              "SINCE" SP date /
///              "SUBJECT" SP astring /
///              "TEXT" SP astring /
///              "TO" SP astring /
///              "UNANSWERED" /
///              "UNDELETED" /
///              "UNFLAGGED" /
///              "UNKEYWORD" SP flag-keyword /
///              "UNSEEN" /
///                ; Above this line were in [IMAP2]
///              "DRAFT" /
///              "HEADER" SP header-fld-name SP astring /
///              "LARGER" SP number /
///              "NOT" SP search-key /
///              "OR" SP search-key SP search-key /
///              "SENTBEFORE" SP date /
///              "SENTON" SP date /
///              "SENTSINCE" SP date /
///              "SMALLER" SP number /
///              "UID" SP sequence-set /
///              "UNDRAFT" /
///              search-modsequence / ; RFC 7162
///              sequence-set /
///              "(" search-key *(SP search-key) ")"
/// ```
///
/// `NOT`, `OR` and a parenthesized list hold search keys themselves. They are
/// parsed with an explicit stack instead of recursion, so what a command
/// nests is not tied to the stack of the thread that parses it.
///
/// `OR` takes two keys, so a search for one of many values is a chain of
/// them: `OR a OR b OR c d`, or as Thunderbird writes it
/// `(OR (OR (OR a b) c) d)`, with thousands of values in one command. Read
/// literally that is a tree as deep as the chain is long, and the tree is
/// copied, compared and dropped recursively. A chain is therefore returned as
/// a balanced tree of `OR`s over its alternatives in the order written, which
/// matches the same messages and is only as deep as the logarithm of its
/// length; parentheses around nothing but such a chain are dropped.
///
/// `max_depth` is the deepest tree returned, counting a key that holds no
/// other key as 1.
pub(crate) fn search_key(max_depth: usize) -> impl Fn(&[u8]) -> IMAPResult<&[u8], SearchKey> {
    move |input: &[u8]| search_key_limited(input, max_depth)
}

/// The start of a search key that holds other search keys.
#[derive(Clone, Copy)]
enum Opener {
    Not,
    Or,
    Group,
}

/// A `NOT`, `OR` or parenthesized list whose inner keys are still being parsed.
enum Pending<'a> {
    Not,
    /// `OR` before its first key.
    OrFirst,
    /// `OR` after its first key.
    OrSecond(Alternatives<'a>),
    /// `(`, the keys read so far and the depth of the deepest.
    Group(Vec<SearchKey<'a>>, usize),
}

/// The alternatives of a chain of `OR`s in the order written (one key when
/// there was no `OR`), and the depth of the deepest.
struct Alternatives<'a> {
    keys: VecDeque<SearchKey<'a>>,
    depth: usize,
}

impl<'a> Alternatives<'a> {
    fn one(key: SearchKey<'a>, depth: usize) -> Self {
        Self {
            keys: VecDeque::from([key]),
            depth,
        }
    }

    /// `self` or `second`. The shorter list is moved into the longer, so a
    /// chain costs the same whichever side it grows on.
    fn or(mut self, mut second: Self) -> Self {
        let depth = self.depth.max(second.depth);
        let keys = if self.keys.len() >= second.keys.len() {
            self.keys.extend(second.keys);
            self.keys
        } else {
            while let Some(key) = self.keys.pop_back() {
                second.keys.push_front(key);
            }
            second.keys
        };
        Self { keys, depth }
    }

    /// One search key matching any of the alternatives, and its depth.
    fn into_key(self) -> (SearchKey<'a>, usize) {
        // A balanced tree over n keys adds ceil(log2(n)) levels.
        let levels = (usize::BITS - (self.keys.len() - 1).leading_zeros()) as usize;
        (balanced_or(self.keys.into()), self.depth + levels)
    }
}

/// `keys`, which is not empty, as a tree of `OR`s whose two sides hold half
/// of the keys each. Its recursion is as deep as that tree.
fn balanced_or(mut keys: Vec<SearchKey>) -> SearchKey {
    if keys.len() == 1 {
        return keys.remove(0);
    }
    let second = keys.split_off(keys.len().div_ceil(2));
    SearchKey::Or(Box::new(balanced_or(keys)), Box::new(balanced_or(second)))
}

fn search_key_limited(mut input: &[u8], max_depth: usize) -> IMAPResult<&[u8], SearchKey> {
    let too_deep = |input| {
        nom::Err::Failure(IMAPParseError {
            input,
            kind: IMAPErrorKind::RecursionLimitExceeded,
        })
    };
    let mut opener = alt((
        value(Opener::Not, tuple((tag_no_case(b"NOT"), sp))),
        value(Opener::Or, tuple((tag_no_case(b"OR"), sp))),
        value(Opener::Group, tag(b"(")),
    ));
    let mut pending: Vec<Pending> = Vec::new();

    loop {
        // A search key starts at `input`.
        let mut parsed = match opener(input) {
            Ok((remaining, opener)) => {
                // What is open is kept in memory until it closes.
                if pending.len() >= MAX_OPEN_SEARCH_KEYS {
                    return Err(too_deep(input));
                }
                input = remaining;
                pending.push(match opener {
                    Opener::Not => Pending::Not,
                    Opener::Or => Pending::OrFirst,
                    Opener::Group => Pending::Group(Vec::new(), 0),
                });
                continue;
            }
            Err(nom::Err::Error(_)) => {
                let (remaining, key) = simple_search_key(input)?;
                input = remaining;
                Alternatives::one(key, 1)
            }
            Err(error) => return Err(error),
        };

        // `parsed` is complete: hand it to what encloses it, until something
        // needs another key or nothing is left.
        loop {
            if parsed.depth > max_depth {
                return Err(too_deep(input));
            }
            match pending.pop() {
                None => {
                    let (key, depth) = parsed.into_key();
                    if depth > max_depth {
                        return Err(too_deep(input));
                    }
                    return Ok((input, key));
                }
                Some(Pending::Not) => {
                    let (key, depth) = parsed.into_key();
                    parsed = Alternatives::one(SearchKey::Not(Box::new(key)), depth + 1);
                }
                Some(Pending::OrFirst) => {
                    let (remaining, _) = sp(input)?;
                    input = remaining;
                    pending.push(Pending::OrSecond(parsed));
                    break;
                }
                Some(Pending::OrSecond(first)) => parsed = first.or(parsed),
                Some(Pending::Group(mut keys, deepest)) => match sp(input) {
                    Ok((remaining, _)) => {
                        input = remaining;
                        let (key, depth) = parsed.into_key();
                        keys.push(key);
                        pending.push(Pending::Group(keys, deepest.max(depth)));
                        break;
                    }
                    Err(nom::Err::Error(_)) => {
                        let (remaining, _) = tag(b")")(input)?;
                        input = remaining;
                        // Parentheses around one chain of ORs only group it.
                        if !(keys.is_empty() && parsed.keys.len() > 1) {
                            let (key, depth) = parsed.into_key();
                            keys.push(key);
                            parsed = Alternatives::one(
                                SearchKey::And(Vec1::unvalidated(keys)),
                                deepest.max(depth) + 1,
                            );
                        }
                    }
                    Err(error) => return Err(error),
                },
            }
        }
    }
}

/// A search key that holds no other search key.
fn simple_search_key(input: &[u8]) -> IMAPResult<&[u8], SearchKey> {
    alt((
        alt((
            value(SearchKey::All, tag_no_case(b"ALL")),
            value(SearchKey::Answered, tag_no_case(b"ANSWERED")),
            map(tuple((tag_no_case(b"BCC"), sp, astring)), |(_, _, val)| {
                SearchKey::Bcc(val)
            }),
            map(
                tuple((tag_no_case(b"BEFORE"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::Before(date),
            ),
            map(tuple((tag_no_case(b"BODY"), sp, astring)), |(_, _, val)| {
                SearchKey::Body(val)
            }),
            map(tuple((tag_no_case(b"CC"), sp, astring)), |(_, _, val)| {
                SearchKey::Cc(val)
            }),
            value(SearchKey::Deleted, tag_no_case(b"DELETED")),
            value(SearchKey::Flagged, tag_no_case(b"FLAGGED")),
            map(tuple((tag_no_case(b"FROM"), sp, astring)), |(_, _, val)| {
                SearchKey::From(val)
            }),
            map(
                // Note: `flag_keyword` parser returns `Flag`. Because Rust does not have first-class enum variants
                // it is not possible to fix SearchKey(Flag::Keyword), but only SearchKey(Flag).
                // Thus `SearchKey::Keyword(Atom)` is used instead. This is, why we use also `atom` parser here and not `flag_keyword` parser.
                tuple((tag_no_case(b"KEYWORD"), sp, atom)),
                |(_, _, val)| SearchKey::Keyword(val),
            ),
            value(SearchKey::New, tag_no_case(b"NEW")),
            value(SearchKey::Old, tag_no_case(b"OLD")),
            map(
                tuple((tag_no_case(b"ON"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::On(date),
            ),
            value(SearchKey::Recent, tag_no_case(b"RECENT")),
            value(SearchKey::Seen, tag_no_case(b"SEEN")),
            map(
                tuple((tag_no_case(b"SINCE"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::Since(date),
            ),
            map(
                tuple((tag_no_case(b"SUBJECT"), sp, astring)),
                |(_, _, val)| SearchKey::Subject(val),
            ),
            map(tuple((tag_no_case(b"TEXT"), sp, astring)), |(_, _, val)| {
                SearchKey::Text(val)
            }),
            map(tuple((tag_no_case(b"TO"), sp, astring)), |(_, _, val)| {
                SearchKey::To(val)
            }),
        )),
        alt((
            value(SearchKey::Unanswered, tag_no_case(b"UNANSWERED")),
            value(SearchKey::Undeleted, tag_no_case(b"UNDELETED")),
            value(SearchKey::Unflagged, tag_no_case(b"UNFLAGGED")),
            map(
                // Note: `flag_keyword` parser returns `Flag`. Because Rust does not have first-class enum variants
                // it is not possible to fix SearchKey(Flag::Keyword), but only SearchKey(Flag).
                // Thus `SearchKey::Keyword(Atom)` is used instead. This is, why we use also `atom` parser here and not `flag_keyword` parser.
                tuple((tag_no_case(b"UNKEYWORD"), sp, atom)),
                |(_, _, val)| SearchKey::Unkeyword(val),
            ),
            value(SearchKey::Unseen, tag_no_case(b"UNSEEN")),
            value(SearchKey::Draft, tag_no_case(b"DRAFT")),
            map(
                tuple((tag_no_case(b"HEADER"), sp, header_fld_name, sp, astring)),
                |(_, _, key, _, val)| SearchKey::Header(key, val),
            ),
            map(
                tuple((tag_no_case(b"LARGER"), sp, number)),
                |(_, _, val)| SearchKey::Larger(val),
            ),
            map(
                tuple((tag_no_case(b"SENTBEFORE"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::SentBefore(date),
            ),
            map(
                tuple((tag_no_case(b"SENTON"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::SentOn(date),
            ),
            map(
                tuple((tag_no_case(b"SENTSINCE"), sp, map_opt(date, |date| date))),
                |(_, _, date)| SearchKey::SentSince(date),
            ),
            map(
                tuple((tag_no_case(b"SMALLER"), sp, number)),
                |(_, _, val)| SearchKey::Smaller(val),
            ),
            map(
                tuple((tag_no_case(b"UID"), sp, sequence_set)),
                |(_, _, val)| SearchKey::Uid(val),
            ),
            value(SearchKey::Undraft, tag_no_case(b"UNDRAFT")),
            #[cfg(feature = "ext_condstore_qresync")]
            map(search_modsequence, |(entry, modseq)| {
                SearchKey::ModSequence { entry, modseq }
            }),
            map(sequence_set, SearchKey::SequenceSet),
        )),
    ))(input)
}

/// ```abnf
/// search-criteria = charset 1*(SP search-key)
/// ```
pub(crate) fn search_criteria(input: &[u8]) -> IMAPResult<&[u8], (Charset, Vec1<SearchKey>)> {
    let mut parser = separated_pair(
        charset,
        sp,
        map(
            separated_list1(sp, search_key(MAX_SEARCH_KEY_DEPTH)),
            Vec1::unvalidated,
        ),
    );

    let (remaining, (charset, search_keys)) = parser(input)?;

    Ok((remaining, (charset, search_keys)))
}

#[cfg(test)]
mod tests {
    use imap_types::{
        core::{AString, Atom},
        datetime::NaiveDate,
        sequence::{Sequence, SequenceSet},
    };

    use super::*;
    use crate::testing::known_answer_test_encode;

    #[test]
    fn test_parse_search() {
        use imap_types::{
            search::SearchKey::*,
            sequence::{SeqOrUid::Value, Sequence::*, SequenceSet as SequenceSetData},
        };

        let (_rem, val) = search(b"search (uid 5)???").unwrap();
        assert_eq!(
            val,
            CommandBody::Search {
                charset: None,
                criteria: Vec1::from(And(Vec1::from(Uid(SequenceSetData(
                    vec![Single(Value(5.try_into().unwrap()))]
                        .try_into()
                        .unwrap()
                ))))),
                uid: false,
            }
        );

        let (_rem, val) = search(b"search (uid 5 or uid 5 (uid 1 uid 2) not uid 5)???").unwrap();
        let expected = CommandBody::Search {
            charset: None,
            criteria: Vec1::from(And(vec![
                Uid(SequenceSetData(
                    vec![Single(Value(5.try_into().unwrap()))]
                        .try_into()
                        .unwrap(),
                )),
                Or(
                    Box::new(Uid(SequenceSetData(
                        vec![Single(Value(5.try_into().unwrap()))]
                            .try_into()
                            .unwrap(),
                    ))),
                    Box::new(And(vec![
                        Uid(SequenceSetData(
                            vec![Single(Value(1.try_into().unwrap()))]
                                .try_into()
                                .unwrap(),
                        )),
                        Uid(SequenceSetData(
                            vec![Single(Value(2.try_into().unwrap()))]
                                .try_into()
                                .unwrap(),
                        )),
                    ]
                    .try_into()
                    .unwrap())),
                ),
                Not(Box::new(Uid(SequenceSetData(
                    vec![Single(Value(5.try_into().unwrap()))]
                        .try_into()
                        .unwrap(),
                )))),
            ]
            .try_into()
            .unwrap())),
            uid: false,
        };
        assert_eq!(val, expected);
    }

    #[test]
    fn test_parse_search_key() {
        assert!(search_key(1)(b"1:5|").is_ok());
        assert!(search_key(1)(b"(1:5)|").is_err());
        assert!(search_key(2)(b"(1:5)|").is_ok());
        assert!(search_key(2)(b"((1:5))|").is_err());
    }

    /// A search for any of `count` Message-IDs as Thunderbird writes it:
    /// `(OR (OR (OR a b) c) d)`.
    fn left_nested_or(count: usize) -> String {
        let mut search = "(OR ".repeat(count - 1);
        search.push_str("HEADER Message-ID <0@example.com>");
        for id in 1..count {
            search.push_str(&format!(" HEADER Message-ID <{id}@example.com>)"));
        }
        search
    }

    /// The same search as RFC 3501 writes it: `OR a OR b OR c d`.
    fn right_nested_or(count: usize) -> String {
        let mut search = String::new();
        for id in 0..count - 1 {
            search.push_str(&format!("OR HEADER Message-ID <{id}@example.com> "));
        }
        search.push_str(&format!("HEADER Message-ID <{}@example.com>", count - 1));
        search
    }

    /// The keys of `key` that hold no other key, in the order written, and
    /// the depth of `key`.
    fn leaves_and_depth<'a, 'k>(key: &'k SearchKey<'a>) -> (Vec<&'k SearchKey<'a>>, usize) {
        let mut leaves = Vec::new();
        let mut deepest = 0;
        let mut todo = vec![(key, 1)];
        while let Some((key, depth)) = todo.pop() {
            deepest = deepest.max(depth);
            match key {
                SearchKey::Not(inner) => todo.push((inner, depth + 1)),
                SearchKey::Or(left, right) => {
                    todo.push((right, depth + 1));
                    todo.push((left, depth + 1));
                }
                SearchKey::And(keys) => {
                    todo.extend(keys.as_ref().iter().rev().map(|key| (key, depth + 1)))
                }
                leaf => leaves.push(leaf),
            }
        }
        (leaves, deepest)
    }

    #[test]
    fn test_parse_search_key_nested_forms() {
        use imap_types::search::SearchKey::*;

        // A chain of ORs is one balanced tree over its alternatives, and
        // parentheses around nothing but a chain are dropped.
        let (remaining, key) = search_key(8)(b"(OR (OR SEEN NOT DRAFT) (NEW OLD)) ALL").unwrap();
        assert_eq!(remaining, b" ALL");
        assert_eq!(
            key,
            Or(
                Box::new(Or(Box::new(Seen), Box::new(Not(Box::new(Draft))))),
                Box::new(And(Vec1::try_from(vec![New, Old]).unwrap())),
            )
        );

        let (remaining, key) = search_key(8)(b"or not not seen or draft new\r\n").unwrap();
        assert_eq!(remaining, b"\r\n");
        assert_eq!(
            key,
            Or(
                Box::new(Or(
                    Box::new(Not(Box::new(Not(Box::new(Seen))))),
                    Box::new(Draft)
                )),
                Box::new(New),
            )
        );

        // Other parentheses stay a list.
        let (_, key) = search_key(8)(b"((OR SEEN DRAFT) (NEW))|").unwrap();
        assert_eq!(
            key,
            And(Vec1::try_from(vec![
                Or(Box::new(Seen), Box::new(Draft)),
                And(Vec1::from(New)),
            ])
            .unwrap())
        );

        // Each form still needs all of its keys and its closing parenthesis.
        for incomplete in [
            b"NOT |".as_ref(),
            b"OR SEEN|",
            b"OR SEEN |",
            b"(SEEN|",
            b"(SEEN |",
            b"()|",
            b"(SEEN DRAFT|",
            b"(OR SEEN DRAFT|",
        ] {
            assert!(
                matches!(search_key(8)(incomplete), Err(nom::Err::Error(_))),
                "{}",
                String::from_utf8_lossy(incomplete)
            );
        }
    }

    #[test]
    fn test_parse_search_key_depth_limit() {
        let too_deep = |result: IMAPResult<&[u8], SearchKey>| {
            matches!(
                result,
                Err(nom::Err::Failure(IMAPParseError {
                    kind: IMAPErrorKind::RecursionLimitExceeded,
                    ..
                }))
            )
        };

        assert!(search_key(3)(b"NOT NOT SEEN|").is_ok());
        assert!(too_deep(search_key(2)(b"NOT NOT SEEN|")));
        // Four alternatives are two levels of OR, however they were nested.
        for chain in [
            b"OR SEEN OR DRAFT OR NEW OLD|".as_ref(),
            b"OR OR OR SEEN DRAFT NEW OLD|",
            b"(OR (OR (OR SEEN DRAFT) NEW) OLD)|",
        ] {
            assert!(search_key(3)(chain).is_ok());
            assert!(too_deep(search_key(2)(chain)));
        }

        // What may be open at once is limited whatever it would become.
        for opener in ["(", "NOT ", "OR SEEN "] {
            let search = format!("{}SEEN", opener.repeat(MAX_OPEN_SEARCH_KEYS + 1));
            assert!(too_deep(search_key(MAX_SEARCH_KEY_DEPTH)(
                search.as_bytes()
            )));
        }
    }

    /// The largest searches the parser accepts are parsed, copied, compared
    /// and dropped on a thread with the stack of an ordinary worker thread
    /// (rockliffe/mailsite-server#2703).
    #[test]
    fn test_parse_search_key_at_its_limits() {
        const ALTERNATIVES: usize = 16_000;

        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let expected: Vec<String> = (0..ALTERNATIVES)
                    .map(|id| format!("<{id}@example.com>"))
                    .collect();
                for search in [left_nested_or(ALTERNATIVES), right_nested_or(ALTERNATIVES)] {
                    let input = format!("{search}\r\n");
                    let (remaining, key) =
                        search_key(MAX_SEARCH_KEY_DEPTH)(input.as_bytes()).unwrap();
                    assert_eq!(remaining, b"\r\n");

                    let (leaves, depth) = leaves_and_depth(&key);
                    assert_eq!(depth, 15);
                    let ids: Vec<String> = leaves
                        .into_iter()
                        .map(|leaf| match leaf {
                            SearchKey::Header(_, value) => {
                                String::from_utf8(value.as_ref().to_vec()).unwrap()
                            }
                            other => panic!("{other:?}"),
                        })
                        .collect();
                    assert_eq!(ids, expected);

                    let copy = key.clone();
                    let owned = imap_types::IntoStatic::into_static(key);
                    assert!(owned == copy);
                }

                // The deepest tree returned.
                let deepest = format!("{}SEEN\r\n", "NOT ".repeat(MAX_SEARCH_KEY_DEPTH - 1));
                let (_, key) = search_key(MAX_SEARCH_KEY_DEPTH)(deepest.as_bytes()).unwrap();
                assert_eq!(leaves_and_depth(&key).1, MAX_SEARCH_KEY_DEPTH);
                let copy = key.clone();
                let owned = imap_types::IntoStatic::into_static(key);
                assert!(owned == copy);
                assert!(
                    search_key(MAX_SEARCH_KEY_DEPTH)(format!("NOT {deepest}").as_bytes()).is_err()
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn test_encode_search_key() {
        let tests = [
            (
                SearchKey::And(Vec1::try_from(vec![SearchKey::Answered]).unwrap()),
                b"(ANSWERED)".as_ref(),
            ),
            (
                SearchKey::And(Vec1::try_from(vec![SearchKey::Answered, SearchKey::Seen]).unwrap()),
                b"(ANSWERED SEEN)".as_ref(),
            ),
            (
                SearchKey::SequenceSet(SequenceSet::try_from(1).unwrap()),
                b"1",
            ),
            (SearchKey::All, b"ALL"),
            (SearchKey::Answered, b"ANSWERED"),
            (SearchKey::Bcc(AString::try_from("A").unwrap()), b"BCC A"),
            (
                SearchKey::Before(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"BEFORE \"12-Apr-2023\"",
            ),
            (SearchKey::Body(AString::try_from("A").unwrap()), b"BODY A"),
            (SearchKey::Cc(AString::try_from("A").unwrap()), b"CC A"),
            (SearchKey::Deleted, b"DELETED"),
            (SearchKey::Draft, b"DRAFT"),
            (SearchKey::Flagged, b"FLAGGED"),
            (SearchKey::From(AString::try_from("A").unwrap()), b"FROM A"),
            (
                SearchKey::Header(
                    AString::try_from("A").unwrap(),
                    AString::try_from("B").unwrap(),
                ),
                b"HEADER A B",
            ),
            (
                SearchKey::Keyword(Atom::try_from("A").unwrap()),
                b"KEYWORD A",
            ),
            (SearchKey::Larger(42), b"LARGER 42"),
            (SearchKey::New, b"NEW"),
            (SearchKey::Not(Box::new(SearchKey::New)), b"NOT NEW"),
            (SearchKey::Old, b"OLD"),
            (
                SearchKey::On(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"ON \"12-Apr-2023\"",
            ),
            (
                SearchKey::Or(Box::new(SearchKey::New), Box::new(SearchKey::Recent)),
                b"OR NEW RECENT",
            ),
            (SearchKey::Recent, b"RECENT"),
            (SearchKey::Seen, b"SEEN"),
            (
                SearchKey::SentBefore(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"SENTBEFORE \"12-Apr-2023\"",
            ),
            (
                SearchKey::SentOn(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"SENTON \"12-Apr-2023\"",
            ),
            (
                SearchKey::SentSince(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"SENTSINCE \"12-Apr-2023\"",
            ),
            (
                SearchKey::Since(
                    NaiveDate::try_from(chrono::NaiveDate::from_ymd_opt(2023, 4, 12).unwrap())
                        .unwrap(),
                ),
                b"SINCE \"12-Apr-2023\"",
            ),
            (SearchKey::Smaller(1337), b"SMALLER 1337"),
            (
                SearchKey::Subject(AString::try_from("A").unwrap()),
                b"SUBJECT A",
            ),
            (SearchKey::Text(AString::try_from("A").unwrap()), b"TEXT A"),
            (SearchKey::To(AString::try_from("A").unwrap()), b"TO A"),
            (
                SearchKey::Uid(SequenceSet::from(Sequence::try_from(1..).unwrap())),
                b"UID 1:*",
            ),
            (SearchKey::Unanswered, b"UNANSWERED"),
            (SearchKey::Undeleted, b"UNDELETED"),
            (SearchKey::Undraft, b"UNDRAFT"),
            (SearchKey::Unflagged, b"UNFLAGGED"),
            (
                SearchKey::Unkeyword(Atom::try_from("A").unwrap()),
                b"UNKEYWORD A",
            ),
            (SearchKey::Unseen, b"UNSEEN"),
        ];

        for test in tests {
            known_answer_test_encode(test);
        }
    }
}
