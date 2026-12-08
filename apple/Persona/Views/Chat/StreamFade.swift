import QuartzCore
import Synchronization
import SwiftUI

/// What a streaming reply's reveal shows new fades in (#26420): each step's new words together, over 150 ms (the web's
/// `FADE_MS`, `wordFade.ts`). Only the drawing changes: the reveal still lays the reply out 10 times a second
/// (`StreamRevealClock`, whole words since #26224), and each step is one SwiftUI animation of `StreamFadeRenderer`'s
/// value, which redraws the glyphs already laid out with their opacity.
///
/// A fade per word on its own timeline (a renderer given the time every frame, like the web) cost the main thread
/// about twice what the reveal does on the recorded streams (#26420: 550 / 525 ms/s against 291 / 265); this is the
/// issue's fallback, one animation a step.
///
/// MarkdownUI draws the block being written as several `Text`s (paragraphs, list items, cells) and says nothing of which
/// characters are new, so the store tells them apart by their layout: a reveal only appends whole words, so a `Text`
/// that grew starts with the glyphs, at the same places, of one drawn before, and its glyphs past those are new. The
/// caret (" ▍") that ends a growing paragraph moves at every step: the old caret's places may differ, and the new caret
/// shows at once. A `Text` laid out again with as many glyphs (a table's columns widened) keeps its steps.
nonisolated final class StreamFadeStore: Sendable {
    /// One step's fade.
    static let fade: TimeInterval = 0.15
    /// Layouts kept (the block being written has a few `Text`s; the least recently drawn go first).
    static let keep = 64
    /// The caret after a growing paragraph's words: " ▍" (`StreamTail`).
    static let caretGlyphs = 2

    private struct Key: Hashable { var count: Int; var lines: Int; var width: Int; var height: Int }
    private struct Place: Equatable { var line: Int; var x: Int }
    private struct Entry {
        var places: [Place]
        /// The reveal step each glyph came with; 0: shown at once.
        var steps: [Int]
        var used: UInt64
    }

    private struct State {
        var entries: [Key: Entry] = [:]
        var clock: UInt64 = 0
    }

    private let state = Mutex(State())

    /// The step each of `layout`'s glyphs came with (found, or `step` for the new ones).
    func steps(for layout: Text.Layout, step: Int) -> [Int] {
        let key = Self.key(layout)
        guard key.count > 0 else { return [] }
        return state.withLock { state in
            state.clock &+= 1
            let now = state.clock
            if var hit = state.entries[key] {
                hit.used = now
                state.entries[key] = hit
                return hit.steps
            }
            let places = Self.places(layout, count: key.count)
            // The earlier layout this one continues: it starts with all of that one but at most its last two glyphs,
            // the " ▍" a growing paragraph ends in, whose places the next glyphs take (kerned: a "." after a "y" sits
            // further left than the space did). The longest such start wins.
            var kept = 0
            var parent: Entry?
            for e in state.entries.values where e.places.count - Self.caretGlyphs <= places.count {
                let common = Self.commonStart(e.places, places)
                if common >= e.places.count - Self.caretGlyphs, common > kept || parent == nil { (kept, parent) = (common, e) }
            }
            // Nothing it continues, but one as long drawn lately: the same text laid out again.
            if parent == nil, let same = state.entries.values.filter({ $0.places.count == places.count }).max(by: { $0.used < $1.used }) {
                (kept, parent) = (places.count, same)
            }
            var steps = [Int](repeating: step, count: places.count)
            if let parent { steps.replaceSubrange(0..<kept, with: parent.steps[0..<kept]) }
            // When it replaced the old caret, its own last two glyphs are the new caret: shown at once.
            if let parent, kept < parent.places.count {
                for i in max(kept, places.count - Self.caretGlyphs)..<places.count { steps[i] = 0 }
            }
            if state.entries.count >= Self.keep, let oldest = state.entries.min(by: { $0.value.used < $1.value.used }) {
                state.entries[oldest.key] = nil
            }
            state.entries[key] = Entry(places: places, steps: steps, used: now)
            return steps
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

/// Draws a streaming block's glyphs: those of step k at opacity `value - (k - 1)`. `value` is animated to `step` at each
/// reveal step, so a step's new glyphs go from clear to solid together; glyphs of earlier steps are solid.
nonisolated struct StreamFadeRenderer: TextRenderer {
    let store: StreamFadeStore
    let step: Int
    var value: Double

    var animatableData: Double {
        get { value }
        set { value = newValue }
    }

    func draw(layout: Text.Layout, in ctx: inout GraphicsContext) {
        let steps = store.steps(for: layout, step: step)
        let solid = Int(value.rounded(.down)) // glyphs of steps up to here are in
        guard let last = steps.max(), last > solid else {
            for line in layout { ctx.draw(line) }
            return
        }
        #if DEBUG || PERF_SIGNPOST
        StreamFadeTrace.frame(CACurrentMediaTime())
        #endif
        var i = 0
        for line in layout {
            let count = line.reduce(0) { $0 + $1.count }
            // A line whose glyphs are all in is drawn whole.
            if steps[i..<min(steps.count, i + count)].allSatisfy({ $0 <= solid }) {
                ctx.draw(line)
                i += count
                continue
            }
            for run in line {
                for g in run.indices {
                    let k = i < steps.count ? steps[i] : 0
                    i += 1
                    let a = k <= solid ? 1 : min(1, max(0, value - Double(k - 1)))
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

/// The block being written, its new words fading in step by step: one animation of the renderer's value a step, which
/// SwiftUI draws without evaluating the block again. Without a store (Reply Animation off, Reduce Motion) it is the block
/// as it was, with nothing added.
struct StreamFadeModifier: ViewModifier {
    let store: StreamFadeStore?
    var step: Int

    func body(content: Content) -> some View {
        if let store {
            content.animation(.linear(duration: StreamFadeStore.fade)) {
                $0.textRenderer(StreamFadeRenderer(store: store, step: step, value: Double(step)))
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
            // Every growing `Text` of a frame draws at about the same time: noted once.
            guard times.last.map({ abs($0 - t) > 0.004 }) ?? true else { return false }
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
