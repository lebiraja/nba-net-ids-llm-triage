# UI design brief

The UI is what the visiting panel sees. It gets real effort: it must look designed for this product, not like a
template. It is projected in a lab, at 1366x768 and 1920x1080.

## Stack
React 18 + TypeScript + Vite + Tailwind, in `web/`, built by a Node stage in the Dockerfile and served by the
FastAPI app. Charts: Apache ECharts (or hand-written SVG where clearer). Icons: lucide-react. Fonts bundled from
npm (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`). NOTHING is loaded from a CDN or the
internet at runtime: the demo must work offline.

## Look
- Light theme (projectors wash out dark ones): near-white page, white panels, hairline borders, almost no shadow.
- One accent colour (deep teal or blue). Red/amber/green only to mean severity or state, always with a text label.
- 8px spacing grid. Body 15-16px, nothing under 13px, key numbers 32-48px with tabular figures.
- Addresses, ports, signature ids in the monospace font.
- Banned: purple gradients, glows, gradient text, glassmorphism, emoji, pill "New" badges, pulsing decoration,
  uppercase letter-spaced labels, walls of identical stat cards.

## Behaviour
- Designed empty, loading, error and offline states; each says what to do next.
- No layout jumps on refresh; selection and scroll survive polling.
- Transitions 150-250ms, only to explain a change; respect prefers-reduced-motion.
- Keyboard usable, visible focus, WCAG AA contrast, charts readable without colour alone (line style, markers).
- Every screen answers "so what" in a plain sentence, not only numbers.
- Honesty on screen: generated data, replay mode and cached answers are always labelled.

## Verify by looking
Screenshot each screen with headless Chromium in Docker (`mcr.microsoft.com/playwright` image) at 1366x768 and
1920x1080, open the images, fix what looks wrong, and repeat at least twice. Save final shots in
`docs/screenshots/`.

## Screens: intrusion alert triage
1. **Triage** (default): header shows the reduction as one sentence and a small funnel ("N alerts became M
   incidents"). Left: ranked incident queue (severity, plain title, source to target, count, sparkline of time).
   Right: the selected incident: the explanation card first (what happened, why it matters, suggested action,
   confidence, source badge live/fallback/cached/unavailable, "advice only, nothing is executed"), then "why it
   ranks here" (score breakdown), a timeline, and the raw alert samples. Injection attempts get an unmissable
   but calm warning that shows the offending text as inert text.
2. **Evaluation**: grouping reduction and explanation checks, with their limits stated.
3. **How it works**: pipeline diagram and the safety controls in plain words.
All alert text is hostile input: render as text only, never `dangerouslySetInnerHTML`.
