// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A conversation's A2UI surfaces, drawn as text (RFC 0059 §5.4).
 *
 * The rows come from the client core's text rendering of the whole basic
 * catalog (`renderSurface`) — a component of another catalog is a `[Name]`
 * line —
 * the catalog's functions evaluated and each failed check's message under
 * the component it checks. This view only frames them: every live surface
 * stacked oldest first, each with a title; the one with the keys (else the
 * newest) gets the rows it needs first and a hint line saying which keys act,
 * the others what is left (windowed, or just their title).
 *
 * `↑` from an empty composer enters the newest surface; `↑`/`↓` move between
 * the inputs and buttons of every surface, `PgUp`/`PgDn` jump to the
 * previous or next surface, `enter` presses a button, `space` ticks a box or
 * picks the option under `←`/`→`, typing edits a text field, and `esc` goes
 * back to the composer. A gate that also asked with Structured Input can be
 * answered with its form instead (`ctrl+f`).
 */
import React from 'react';
import { Box, Text } from 'ink';
import type { SurfaceLine } from '../../client/index.js';
import { inert } from '../../client/index.js';
import { theme } from '../theme.js';

/** The rows a surface's lines get, at most `max` of them. */
function windowOf(lines: readonly SurfaceLine[], focus: string | undefined, max: number): { shown: SurfaceLine[]; above: number; below: number } {
  if (lines.length <= max) return { shown: [...lines], above: 0, below: 0 };
  if (max <= 0) return { shown: [], above: 0, below: lines.length };
  const at = Math.max(0, lines.findIndex((l) => focus !== undefined && l.focus === focus));
  const start = Math.min(Math.max(0, at - Math.floor(max / 2)), lines.length - max);
  return { shown: lines.slice(start, start + max), above: start, below: lines.length - start - max };
}

/**
 * How many lines each stacked surface shows, given each one's line count,
 * which one is active (has the keys, else the newest), and `budget` — the
 * rows all of them may use, titles and the active one's hint included. The
 * active surface is served first (at least one line); the rest is shared
 * from the newest down. A surface left with none shows its title alone.
 */
export function stackWindows(counts: readonly number[], active: number, budget: number): number[] {
  const out = counts.map(() => 0);
  if (counts.length === 0) return out;
  let left = Math.max(1, budget - counts.length - 1);
  const a = Math.min(Math.max(0, active), counts.length - 1);
  out[a] = Math.min(counts[a], left);
  left -= out[a];
  for (let i = counts.length - 1; i >= 0 && left > 0; i -= 1) {
    if (i === a) continue;
    out[i] = Math.min(counts[i], left);
    left -= out[i];
  }
  return out;
}

/** The rows the stack occupies: a title per surface, the shown lines, and the active one's hint. */
export function stackRows(windows: readonly number[]): number {
  return windows.length === 0 ? 0 : windows.reduce((n, w) => n + w + 1, 1);
}

/** The forms' keys, as `/help` lists them. */
export const FORM_KEYS =
  'forms: ↑ (empty composer) enter the newest · ↑/↓/tab move · pgup/pgdn previous/next form · enter press or open · space tick or pick · ←/→ option, slider, tab · type to edit · ctrl+f a question\'s choices · esc close a modal, else back to the composer';

/** The keys a surface takes, as its hint line says them. */
export function surfaceHint(focused: boolean, kind: string | undefined, form: boolean, many = false, inModal = false): string {
  const alt = form ? ' · ctrl+f answer as a form' : '';
  if (!focused) return `↑ to act on ${many ? 'the forms' : 'it'}${alt}`;
  const what =
    kind === 'Button'
      ? 'enter press'
      : kind === 'CheckBox'
        ? 'space tick'
        : kind === 'ChoicePicker'
          ? '←/→ option · space pick'
          : kind === 'TextField'
            ? 'type to edit'
            : kind === 'DateTimeInput'
              ? 'type the date'
              : kind === 'Slider'
                ? '←/→ adjust'
                : kind === 'Tabs'
                  ? '←/→ tab'
                  : kind === 'Modal'
                    ? 'enter open/close'
                    : '';
  return `↑/↓ move · ${what}${many ? ' · pgup/pgdn other form' : ''} · esc ${inModal ? 'close' : 'back to the composer'}${alt}`;
}

export function SurfaceView({
  id,
  lines,
  focus,
  hint,
  max,
  active = true,
}: {
  /** The surface's id, as the agent named it. */
  id: string;
  lines: readonly SurfaceLine[];
  /** The focused input's key, while the surface has the keys. */
  focus?: string;
  /** The key hint, on the active surface only. */
  hint?: string;
  /** How many of its lines fit. */
  max: number;
  /** Whether this surface has the keys (or is the newest, when none has). */
  active?: boolean;
}): React.JSX.Element {
  const { shown, above, below } = windowOf(lines, focus, Math.max(0, max));
  return (
    <Box flexDirection="column" flexShrink={0}>
      <Text color={theme.dim} wrap="truncate-end">
        {`  ${active ? '◆' : '◇'} ${inert(id)}`}
        {above > 0 ? ` · ${above} above` : ''}
        {below > 0 ? ` · ${below} ${shown.length === 0 ? 'lines' : 'below'}` : ''}
      </Text>
      {shown.map((l, i) => {
        const on = focus !== undefined && l.focus === focus;
        return (
          <Text
            key={i}
            wrap="truncate-end"
            color={on ? theme.accent : l.error ? theme.error : l.dim ? theme.dim : l.button === 'primary' ? theme.accent : undefined}
            bold={on || (l.button === 'primary' && !l.dim)}
          >
            {'  '}
            {l.text}
          </Text>
        );
      })}
      {hint !== undefined ? (
        <Text color={theme.dim} wrap="truncate-end">
          {'  '}
          {hint}
        </Text>
      ) : null}
    </Box>
  );
}
