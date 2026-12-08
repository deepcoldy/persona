import QuartzCore
import Synchronization
import SwiftUI

/// The words of a streaming reply fade in as they are revealed (#26420), as the web's do (`wordFade.ts`: 150 ms each,
/// one after another). Only the drawing changes: the reveal still lays the reply out 10 times a second
/// (`StreamRevealClock`, whole words since #26224), and while a fade runs a `TextRenderer` redraws the glyphs already laid
/// out with their opacity, each frame, without laying anything out again.
///
/// MarkdownUI draws the block being written as several `Text`s (paragraphs, list items, cells) and says nothing of which
/// characters are new, so the store tells them apart by their layout: a reveal only appends whole words, so a `Text`
/// that grew starts with the glyphs, at the same places, of one drawn before, and its glyphs past those are new. The
/// caret (" ▍") that ends a growing paragraph moves at every step: the old caret's places may differ, and the new caret
/// shows at once. A `Text` laid out again with as many glyphs (a table's columns widened) keeps its timeline.
nonisolated final class StreamFadeStore: Sendable {
    /// One fade's length, as the web's (`FADE_MS`).
    static let fade: CFTimeInterval = 0.15
    /// Each new glyph starts this much after the one before it, at most `staggerMax` after a step's first: about the
    /// web's 16 ms a word.
    static let stagger: CFTimeInterval = 0.004
    static let staggerMax: CFTimeInterval = 0.16
    /// How long after a reveal step its fades may still run.
    static let window: CFTimeInterval = staggerMax + fade + 0.05
    /// Layouts kept (the block being written has a few `Text`s; the least recently drawn go first).
    static let keep = 64
    /// The caret after a growing paragraph's words: " ▍" (`StreamTail`).
    static let caretGlyphs = 2

    private struct Key: Hashable { var count: Int; var lines: Int; var width: Int; var height: Int }
    private struct Place: Equatable { var line: Int; var x: Int }
    private struct Entry {
        var places: [Place]
        /// When each glyph starts to fade in; 0 = shown at once.
        var births: [CFTimeInterval]
        var used: CFTimeInterval
    }

    private let entries = Mutex<[Key: Entry]>([:])
    /// Until when new glyphs fade (the reveal's step plus `window`, while frames are drawn for it); after it, a glyph
    /// that appears shows at once, so text drawn while no frames follow is never left faded out.
    private let armed = Mutex<CFTimeInterval>(0)

    func arm(until t: CFTimeInterval) { armed.withLock { $0 = t } }

    /// When each of `layout`'s glyphs starts to fade in (found, or made at `now` for the new ones).
    func births(for layout: Text.Layout, now: CFTimeInterval) -> [CFTimeInterval] {
        let key = Self.key(layout)
        guard key.count > 0 else { return [] }
        let fadesNew = now < armed.withLock { $0 }
        return entries.withLock { entries in
            if var hit = entries[key] {
                hit.used = now
                entries[key] = hit
                return hit.births
            }
            let places = Self.places(layout, count: key.count)
            // The earlier layout this one continues: it starts with all of that one but at most its last two glyphs,
            // the " ▍" a growing paragraph ends in (`StreamTail`), whose places the next glyphs take (kerned: a "." after
            // a "y" sits further left than the space did). The longest such start wins.
            var kept = 0
            var parent: Entry?
            for e in entries.values where e.places.count - Self.caretGlyphs <= places.count {
                let common = Self.commonStart(e.places, places)
                if common >= e.places.count - Self.caretGlyphs, common > kept || parent == nil { (kept, parent) = (common, e) }
            }
            // Nothing it continues, but one as long drawn lately: the same text laid out again (a table's columns widened).
            if parent == nil, let same = entries.values.filter({ $0.places.count == places.count }).max(by: { $0.used < $1.used }) {
                (kept, parent) = (places.count, same)
            }
            var births = [CFTimeInterval](repeating: 0, count: places.count)
            if let parent { births.replaceSubrange(0..<kept, with: parent.births[0..<kept]) }
            // Past what it continues the glyphs are new. When it replaced the old caret, its own last two glyphs are the
            // new caret: shown at once, not faded in at every step.
            let movedCaret = parent.map { kept < $0.places.count } ?? false
            let fresh = places.count - kept - (movedCaret ? Self.caretGlyphs : 0)
            if fadesNew {
                for i in 0..<max(0, fresh) { births[kept + i] = now + min(Self.staggerMax, Double(i) * Self.stagger) }
            }
            if entries.count >= Self.keep, let oldest = entries.min(by: { $0.value.used < $1.value.used }) {
                entries[oldest.key] = nil
            }
            entries[key] = Entry(places: places, births: births, used: now)
            return births
        }
    }

    private static func commonStart(_ a: [Place], _ b: [Place]) -> Int {
        var i = 0
        let n = min(a.count, b.count)
        while i < n, a[i] == b[i] { i += 1 }
        return i
    }

    private static func key(_ layout: Text.Layout) -> Key {
        var count = 0
        var lines = 0
        var size = CGRect.null
        for line in layout {
            lines += 1
            size = size.union(line.typographicBounds.rect.offsetBy(dx: line.origin.x, dy: line.origin.y))
            for run in line { count += run.count }
        }
        return Key(count: count, lines: lines, width: Int((size.width * 10).rounded()), height: Int((size.height * 10).rounded()))
    }

    /// Each glyph's place, in layout order (the character order of left-to-right text, which a streamed reply is).
    private static func places(_ layout: Text.Layout, count: Int) -> [Place] {
        var out: [Place] = []
        out.reserveCapacity(count)
        for (n, line) in layout.enumerated() {
            for run in line {
                for g in run.indices {
                    out.append(Place(line: n, x: Int(((run[g].typographicBounds.origin.x + line.origin.x) * 10).rounded())))
                }
            }
        }
        return out
    }
}

/// Draws a streaming block's glyphs with their fade at `time` (seconds on `CACurrentMediaTime`).
nonisolated struct StreamFadeRenderer: TextRenderer {
    let store: StreamFadeStore
    let time: CFTimeInterval

    func draw(layout: Text.Layout, in ctx: inout GraphicsContext) {
        let births = store.births(for: layout, now: time)
        guard let last = births.max(), last + StreamFadeStore.fade > time else {
            for line in layout { ctx.draw(line) }
            return
        }
        #if DEBUG || PERF_SIGNPOST
        StreamFadeTrace.frame(time)
        #endif
        var i = 0
        for line in layout {
            let count = line.reduce(0) { $0 + $1.count }
            // A line whose glyphs are all in is drawn whole.
            if births[i..<min(births.count, i + count)].allSatisfy({ $0 + StreamFadeStore.fade <= time }) {
                ctx.draw(line)
                i += count
                continue
            }
            for run in line {
                for g in run.indices {
                    let born = i < births.count ? births[i] : 0
                    i += 1
                    let a = born == 0 ? 1 : min(1, max(0, (time - born) / StreamFadeStore.fade))
                    if a <= 0 { continue }
                    if a >= 1 { ctx.draw(run[g]); continue }
                    var c = ctx
                    c.opacity = a
                    c.draw(run[g])
                }
            }
        }
    }
}

/// The block being written, drawn with its words fading in while `active`: a redraw a frame, nothing laid out again.
/// Without a store (Reply Animation off, Reduce Motion) it is the block as it was, with nothing added.
struct StreamFadeModifier: ViewModifier {
    let store: StreamFadeStore?
    var active: Bool

    func body(content: Content) -> some View {
        if let store {
            TimelineView(.animation(minimumInterval: nil, paused: !active)) { _ in
                content.textRenderer(StreamFadeRenderer(store: store, time: CACurrentMediaTime()))
            }
        } else {
            content
        }
    }
}

#if DEBUG || PERF_SIGNPOST
/// The frames a fade was drawn in (a signpost each, and their times for `FrameStats`' fade cadence).
nonisolated enum StreamFadeTrace {
    private static let times = Mutex<[CFTimeInterval]>([])

    static func frame(_ t: CFTimeInterval) {
        let new = times.withLock { times in
            // Every growing `Text` of a frame draws with the same time: noted once.
            guard times.last.map({ abs($0 - t) > 0.001 }) ?? true else { return false }
            if times.count > 20_000 { times.removeFirst(10_000) }
            times.append(t)
            return true
        }
        if new { PerfTrace.event("Stream fade frame") }
    }

    /// The frames noted since the last call.
    static func take() -> [CFTimeInterval] {
        times.withLock { times in
            defer { times = [] }
            return times
        }
    }
}
#endif
