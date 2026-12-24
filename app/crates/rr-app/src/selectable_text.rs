//! Lightweight selectable read-only text widget for `iced 0.14`.
//!
//! Supports mouse click-and-drag selection, double-click word selection,
//! triple-click select-all, `Ctrl+C` copy to clipboard, and `Ctrl+A` select-all
//! without introducing external dependencies.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::text::{self, IntoFragment, LineHeight, Paragraph as _, Shaping, Wrapping, paragraph};
use iced::advanced::widget::tree::{self, Tree};
use iced::advanced::{Clipboard, Shell, Widget};
use iced::alignment;
use iced::keyboard;
use iced::mouse;
use iced::widget::text as core_text;
use iced::{Color, Element, Event, Length, Pixels, Point, Rectangle, Size, Theme};

/// Maximum interval between consecutive clicks counted as double/triple click.
const MULTI_CLICK_WINDOW: Duration = Duration::from_millis(450);
/// Maximum pointer distance between consecutive clicks counted as double/triple click.
const MULTI_CLICK_RADIUS_SQ: f32 = 16.0;

/// Constructs a selectable text widget matching `iced::widget::text`.
#[must_use]
pub fn selectable_text<'a>(content: impl IntoFragment<'a>) -> SelectableText<'a> {
    SelectableText::new(content)
}

/// Interactive read-only text widget with drag selection and `Ctrl+C` / `Ctrl+A` support.
#[derive(Debug)]
pub struct SelectableText<'a> {
    content: Cow<'a, str>,
    size: Option<Pixels>,
    line_height: LineHeight,
    width: Length,
    height: Length,
    color: Option<Color>,
    align_x: text::Alignment,
    align_y: alignment::Vertical,
    shaping: Shaping,
    wrapping: Wrapping,
}

impl<'a> SelectableText<'a> {
    /// Creates a new [`SelectableText`] displaying `content`.
    #[must_use]
    pub fn new(content: impl IntoFragment<'a>) -> Self {
        Self {
            content: content.into_fragment(),
            size: None,
            line_height: LineHeight::default(),
            width: Length::Shrink,
            height: Length::Shrink,
            color: None,
            align_x: text::Alignment::Default,
            align_y: alignment::Vertical::Top,
            shaping: Shaping::Auto,
            wrapping: Wrapping::default(),
        }
    }

    /// Sets the font size.
    #[must_use]
    pub fn size(mut self, size: impl Into<Pixels>) -> Self {
        self.size = Some(size.into());
        self
    }

    /// Sets the widget width.
    #[must_use]
    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.width = width.into();
        self
    }

    /// Sets the widget height.
    #[must_use]
    pub fn height(mut self, height: impl Into<Length>) -> Self {
        self.height = height.into();
        self
    }

    /// Sets an explicit text color.
    #[must_use]
    pub const fn color(mut self, color: Color) -> Self {
        self.color = Some(color);
        self
    }

    /// Conditionally sets an explicit text color.
    #[must_use]
    pub const fn color_maybe(mut self, color: Option<Color>) -> Self {
        self.color = color;
        self
    }
}

#[derive(Default)]
struct State {
    paragraph: paragraph::Plain<<iced::Renderer as text::Renderer>::Paragraph>,
    anchor: Option<usize>,
    cursor: Option<usize>,
    dragging: bool,
    active: bool,
    last_click: Option<(Instant, Point, u8)>,
    last_line_height_px: f32,
}

impl State {
    fn selection_range(&self, len: usize) -> Option<(usize, usize)> {
        let a = self.anchor?.min(len);
        let b = self.cursor?.min(len);
        (a != b).then_some((a.min(b), a.max(b)))
    }

    fn clear_selection(&mut self) {
        self.anchor = None;
        self.cursor = None;
        self.dragging = false;
    }

    fn register_click(&mut self, pos: Point) -> u8 {
        let now = Instant::now();
        let count = if let Some((prev_at, prev_pos, prev_count)) = self.last_click {
            let dx = pos.x - prev_pos.x;
            let dy = pos.y - prev_pos.y;
            if now.duration_since(prev_at) <= MULTI_CLICK_WINDOW
                && (dx * dx + dy * dy) <= MULTI_CLICK_RADIUS_SQ
            {
                (prev_count % 3) + 1
            } else {
                1
            }
        } else {
            1
        };
        self.last_click = Some((now, pos, count));
        count
    }
}

impl<Message> Widget<Message, Theme, iced::Renderer> for SelectableText<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        Size {
            width: self.width,
            height: self.height,
        }
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<State>();
        let size = self.size.unwrap_or_else(|| text::Renderer::default_size(renderer));
        state.last_line_height_px = self.line_height.to_absolute(size).0.max(1.0);
        let format = core_text::Format {
            width: self.width,
            height: self.height,
            line_height: self.line_height,
            size: self.size,
            font: None,
            align_x: self.align_x,
            align_y: self.align_y,
            shaping: self.shaping,
            wrapping: self.wrapping,
        };
        core_text::layout(&mut state.paragraph, renderer, limits, self.content.as_ref(), format)
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let content = self.content.as_ref();
        let bounds = layout.bounds();

        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let Some(pos) = cursor.position_in(bounds) else {
                    if state.active || state.anchor.is_some() {
                        state.active = false;
                        state.clear_selection();
                        shell.request_redraw();
                    }
                    return;
                };
                let clicks = state.register_click(pos);
                state.active = true;
                match clicks {
                    2 => {
                        let byte_idx = hit_byte_offset(state, content, pos);
                        let (start, end) = word_range(content, byte_idx);
                        state.anchor = Some(start);
                        state.cursor = Some(end);
                        state.dragging = false;
                    }
                    3 => {
                        state.anchor = Some(0);
                        state.cursor = Some(content.len());
                        state.dragging = false;
                    }
                    _ => {
                        let byte_idx = hit_byte_offset(state, content, pos);
                        state.anchor = Some(byte_idx);
                        state.cursor = Some(byte_idx);
                        state.dragging = true;
                    }
                }
                shell.capture_event();
                shell.request_redraw();
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if !state.dragging {
                    return;
                }
                let Some(pos) = cursor.position() else {
                    return;
                };
                let local = Point::new(pos.x - bounds.x, pos.y - bounds.y);
                let byte_idx = hit_byte_offset(state, content, local);
                if state.cursor != Some(byte_idx) {
                    state.cursor = Some(byte_idx);
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.dragging {
                    state.dragging = false;
                    shell.request_redraw();
                }
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                if !modifiers.command() || !state.active {
                    return;
                }
                if let keyboard::Key::Character(ch) = key {
                    if ch.eq_ignore_ascii_case("c") {
                        if let Some((start, end)) = state.selection_range(content.len()) {
                            let slice = safe_slice(content, start, end);
                            if !slice.is_empty() {
                                clipboard.write(iced::advanced::clipboard::Kind::Standard, slice.to_owned());
                                shell.capture_event();
                            }
                        }
                    } else if ch.eq_ignore_ascii_case("a") && !content.is_empty() {
                        state.anchor = Some(0);
                        state.cursor = Some(content.len());
                        shell.capture_event();
                        shell.request_redraw();
                    }
                }
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        _tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) {
            mouse::Interaction::Text
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        let bounds = layout.bounds();

        if let Some((start, end)) = state.selection_range(self.content.len()) {
            let palette = theme.extended_palette();
            let highlight = Color {
                a: 0.35,
                ..palette.primary.base.color
            };
            let raw = state.paragraph.raw();
            let line_h = state.last_line_height_px.max(1.0);
            let min_b = raw.min_bounds();
            let content = self.content.as_ref();
            let max_h = min_b.height.max(line_h);
            let mut line_idx = 0usize;
            let mut line_y = 0.0f32;

            while line_y < max_h {
                let mid_y = line_y + line_h * 0.5;
                let left_byte = raw
                    .hit_test(Point::new(0.0, mid_y))
                    .map_or(0, |h| clamp_to_char_boundary(content, h.cursor()));
                let right_byte = raw
                    .hit_test(Point::new(bounds.width.max(min_b.width) + 1.0, mid_y))
                    .map_or(content.len(), |h| clamp_to_char_boundary(content, h.cursor()));
                let (line_start, line_end) = (left_byte.min(right_byte), left_byte.max(right_byte));
                if end > line_start && start <= line_end {
                    let seg_start = start.max(line_start);
                    let seg_end = end.min(line_end);
                    let start_g = byte_to_grapheme_delta(content, line_start, seg_start);
                    let end_g = byte_to_grapheme_delta(content, line_start, seg_end);

                    let x0 = raw
                        .grapheme_position(line_idx, start_g)
                        .map_or(0.0, |p| p.x);
                    let x1 = raw
                        .grapheme_position(line_idx, end_g)
                        .map_or(min_b.width, |p| p.x);
                    let rect_x = bounds.x + x0.min(x1);
                    let rect_w = (x1 - x0).abs().max(if seg_end > seg_start { 4.0 } else { 0.0 });
                    if rect_w > 0.0 {
                        iced::advanced::Renderer::fill_quad(
                            renderer,
                            Quad {
                                bounds: Rectangle {
                                    x: rect_x,
                                    y: bounds.y + line_y,
                                    width: rect_w,
                                    height: line_h,
                                },
                                ..Quad::default()
                            },
                            highlight,
                        );
                    }
                }
                line_idx += 1;
                line_y += line_h;
            }
        }

        let appearance = core_text::Style { color: self.color };
        core_text::draw(
            renderer,
            style,
            bounds,
            state.paragraph.raw(),
            appearance,
            viewport,
        );
    }
}

impl<'a, Message: 'a> From<SelectableText<'a>> for Element<'a, Message, Theme, iced::Renderer> {
    fn from(widget: SelectableText<'a>) -> Self {
        Self::new(widget)
    }
}

fn hit_byte_offset(state: &State, content: &str, local: Point) -> usize {
    if content.is_empty() {
        return 0;
    }
    let min_b = state.paragraph.min_bounds();
    if local.y < 0.0 {
        return 0;
    }
    if local.y > min_b.height {
        return content.len();
    }
    if local.x <= 0.0 && local.y <= state.last_line_height_px {
        return 0;
    }
    if local.x >= min_b.width
        && local.y >= (min_b.height - state.last_line_height_px).max(0.0)
    {
        return content.len();
    }
    let clamped_x = local.x.clamp(0.0, min_b.width.max(1.0));
    let clamped_y = local.y.clamp(0.0, (min_b.height - 0.5).max(0.0));
    state
        .paragraph
        .raw()
        .hit_test(Point::new(clamped_x, clamped_y))
        .map_or_else(
            || if local.x <= 0.0 { 0 } else { content.len() },
            |hit| clamp_to_char_boundary(content, hit.cursor()),
        )
}

/// Clamps `byte_idx` down to the nearest valid UTF-8 character boundary within `s`.
#[must_use]
pub fn clamp_to_char_boundary(s: &str, byte_idx: usize) -> usize {
    let mut idx = byte_idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Safely slices `s` between two potentially unaligned byte offsets.
#[must_use]
pub fn safe_slice(s: &str, start: usize, end: usize) -> &str {
    let lo = clamp_to_char_boundary(s, start.min(end));
    let hi = clamp_to_char_boundary(s, start.max(end));
    &s[lo..hi]
}

/// Expands `byte_idx` to the surrounding word range `(start, end)` for double-click selection.
#[must_use]
pub fn word_range(s: &str, byte_idx: usize) -> (usize, usize) {
    if s.is_empty() {
        return (0, 0);
    }
    let idx = clamp_to_char_boundary(s, byte_idx);
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    if let Some(ch) = s[idx..].chars().next()
        && !is_word(ch)
    {
        return (idx, idx + ch.len_utf8());
    }
    let start = s[..idx]
        .char_indices()
        .rev()
        .take_while(|&(_, ch)| is_word(ch))
        .last()
        .map_or(idx, |(i, _)| i);
    let end = s[idx..]
        .char_indices()
        .take_while(|&(_, ch)| is_word(ch))
        .last()
        .map_or(idx, |(i, ch)| idx + i + ch.len_utf8());
    (start, end)
}

fn byte_to_grapheme_delta(s: &str, line_start: usize, target: usize) -> usize {
    let slice = safe_slice(s, line_start, target);
    slice.chars().count()
}

#[cfg(test)]
mod tests {
    use super::{clamp_to_char_boundary, safe_slice, word_range};

    #[test]
    fn clamp_and_slice_handle_multibyte_utf8_safely() {
        let sample = "Émilien ✓ ⧉ café";
        assert_eq!(clamp_to_char_boundary(sample, 1), 0);
        assert_eq!(clamp_to_char_boundary(sample, 2), 2);
        assert_eq!(safe_slice(sample, 0, 1), "");
        assert_eq!(safe_slice(sample, 0, 2), "É");
        assert_eq!(safe_slice(sample, 999, 0), sample);
    }

    #[test]
    fn word_range_selects_identifier_or_single_symbol() {
        let line = "Connected to Rivals-Revive_EU: ok!";
        let (s, e) = word_range(line, 16);
        assert_eq!(&line[s..e], "Rivals-Revive_EU");

        let (ps, pe) = word_range(line, line.len() - 1);
        assert_eq!(&line[ps..pe], "!");
        assert_eq!(word_range("", 5), (0, 0));
    }
}
