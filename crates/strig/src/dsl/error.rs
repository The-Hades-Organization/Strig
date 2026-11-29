//! Positioned diagnostics: every error of the language says `file:line:column`, what is wrong and,
//! when there is one, how to fix it.

use std::fmt;
use std::sync::Arc;

/// A place in a source: 1-based line and column (counted in characters) and the length of the
/// offending text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Location {
    /// The name given to [`parse`](crate::dsl::parse); the file is never opened by this crate.
    pub file: Arc<str>,
    /// Line, 1-based.
    pub line: u32,
    /// Column, 1-based, counted in characters.
    pub column: u32,
    /// Length of the offending text, in characters; at least 1 for a located error.
    pub len: u32,
}

impl Location {
    /// A location at `line` and `column` of `file`, `len` characters long.
    pub fn new(file: impl Into<Arc<str>>, line: u32, column: u32, len: u32) -> Self {
        Self {
            file: file.into(),
            line,
            column,
            len,
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

/// One error, with the place it points at. A policy that did not come from text (loaded from
/// JSON) has no location.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diagnostic {
    /// Where the problem is; `None` for a policy that did not come from text.
    pub location: Option<Location>,
    /// What is wrong.
    pub message: String,
    /// How to fix it, when there is a suggestion.
    pub hint: Option<String>,
    /// The other side of a conflict: where the clashing declaration lives.
    pub related: Option<Location>,
}

impl Diagnostic {
    /// A diagnostic with `message` at `location`, with no hint and no related place.
    pub fn new(location: Option<Location>, message: impl Into<String>) -> Self {
        Self {
            location,
            message: message.into(),
            hint: None,
            related: None,
        }
    }

    /// Adds a hint on how to fix the problem.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Sets the place of the declaration this one clashes with.
    #[must_use]
    pub fn with_related(mut self, related: Option<Location>) -> Self {
        self.related = related;
        self
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.location {
            Some(at) => write!(f, "{at}: {}", self.message)?,
            None => f.write_str(&self.message)?,
        }
        if let Some(other) = &self.related {
            write!(f, " (also at {other})")?;
        }
        if let Some(hint) = &self.hint {
            write!(f, "\n  hint: {hint}")?;
        }
        Ok(())
    }
}

/// All the errors found in one pass, in source order.
///
/// At most 100 are kept; when more were found the last entry says how many were not shown. It is the
/// error of [`parse`](crate::dsl::parse) and implements [`Display`](std::fmt::Display) with one
/// diagnostic per line, each as `file:line:column: message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostics(Vec<Diagnostic>);

impl Diagnostics {
    /// Wraps `items`, which are kept in the given order.
    pub fn new(items: Vec<Diagnostic>) -> Self {
        Self(items)
    }

    /// Number of diagnostics, counting the closing "and N more" entry when the list was cut.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no diagnostics.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates the diagnostics in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Diagnostic> {
        self.0.iter()
    }

    /// The first diagnostic, if any.
    pub fn first(&self) -> Option<&Diagnostic> {
        self.0.first()
    }

    /// Takes the diagnostics out as a vector.
    pub fn into_vec(self) -> Vec<Diagnostic> {
        self.0
    }
}

impl IntoIterator for Diagnostics {
    type Item = Diagnostic;
    type IntoIter = std::vec::IntoIter<Diagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Diagnostics {
    type Item = &'a Diagnostic;
    type IntoIter = std::slice::Iter<'a, Diagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl fmt::Display for Diagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, item) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{item}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Diagnostics {}

/// The most diagnostics reported at once: past it the rest is only counted.
pub(crate) const MAX_DIAGNOSTICS: usize = 100;

/// Keeps the first [`MAX_DIAGNOSTICS`] and ends with "and N more" when `hidden` or the cut dropped
/// some, so the size of a report never grows with a hostile input.
pub(crate) fn capped(mut items: Vec<Diagnostic>, hidden: usize) -> Vec<Diagnostic> {
    let mut more = hidden;
    if items.len() > MAX_DIAGNOSTICS {
        more += items.len() - MAX_DIAGNOSTICS;
        items.truncate(MAX_DIAGNOSTICS);
    }
    if more > 0 {
        items.push(Diagnostic::new(None, format!("and {more} more errors not shown")));
    }
    items
}

/// A policy that the printer cannot write in the chosen syntax.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PrintError {
    /// The policy holds something the syntax cannot express (a non-finite number, a comment of
    /// more than one line, a policy not in canonical order).
    #[error("cannot print {what}: {reason}")]
    Unrepresentable {
        /// The element that cannot be written.
        what: String,
        /// Why the syntax cannot express it.
        reason: String,
    },
    /// The syntax is declared by the language but not available in this build.
    #[error("the {0} syntax is not available yet")]
    Unsupported(&'static str),
}

/// A source range inside one file, before the file name is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Span {
    pub line: u32,
    pub col: u32,
    pub len: u32,
}

/// An error raised while reading, before the file name is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Raw {
    pub span: Span,
    pub message: String,
    pub hint: Option<String>,
}

impl Raw {
    pub fn new(span: Span, message: impl Into<String>) -> Self {
        Self {
            span,
            message: message.into(),
            hint: None,
        }
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn locate(self, file: &Arc<str>) -> Diagnostic {
        Diagnostic {
            location: Some(Location {
                file: Arc::clone(file),
                line: self.span.line,
                column: self.span.col,
                len: self.span.len.max(1),
            }),
            message: self.message,
            hint: self.hint,
            related: None,
        }
    }
}

pub(crate) type PResult<T> = Result<T, Raw>;
