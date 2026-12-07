// SPDX-License-Identifier: AGPL-3.0-only
/**
 * An A2UI surface, drawn as text (RFC 0059 §5.4).
 *
 * The rows come from the client core's text rendering of the basic catalog
 * (`renderSurface`): Text, Card, Row/Column, List, Button, TextField,
 * CheckBox and ChoicePicker, with every other component a `[Name]` line.
 * This view only frames them: a title, the rows (windowed around the focused
 * input when they do not fit), and a hint line saying which keys act.
 *
 * `↑` from an empty composer enters the surface; `↑`/`↓` move between its
 * inputs and buttons, `enter` presses a button, `space` ticks a box or picks
 * the option under `←`/`→`, typing edits a text field, and `esc` goes back to
 * the composer. A gate that also asked with Structured Input can be answered
 * with its form instead (`ctrl+f`).
 */
import React from 'react';
import { Box, Text } from 'ink';
import type { SurfaceLine } from '../../client/index.js';
import { inert } from '../../client/index.js';
import { theme } from '../theme.js';

/** The rows a surface's lines get, at most `max` of them. */
function windowOf(lines: readonly SurfaceLine[], focus: string | undefined, max: number): { shown: SurfaceLine[]; above: number; below: number } {
  if (lines.length <= max) return { shown: [...lines], above: 0, below: 0 };
  const at = Math.max(0, lines.findIndex((l) => focus !== undefined && l.focus === focus));
  const start = Math.min(Math.max(0, at - Math.floor(max / 2)), lines.length - max);
  return { shown: lines.slice(start, start + max), above: start, below: lines.length - start - max };
}

/** The rows {@link SurfaceView} occupies: its title, its window of lines, and its hint. */
export function surfaceRows(lines: readonly SurfaceLine[], max: number): number {
  return Math.min(lines.length, Math.max(1, max)) + 2;
}

/** The keys a surface takes, as its hint line says them. */
export function surfaceHint(focused: boolean, kind: string | undefined, form: boolean): string {
  const alt = form ? ' · ctrl+f answer as a form' : '';
  if (!focused) return `↑ to act on it${alt}`;
  const what =
    kind === 'Button'
      ? 'enter press'
      : kind === 'CheckBox'
        ? 'space tick'
        : kind === 'ChoicePicker'
          ? '←/→ option · space pick'
          : kind === 'TextField'
            ? 'type to edit'
            : '';
  return `↑/↓ move · ${what} · esc back to the composer${alt}`;
}

export function SurfaceView({
  id,
  lines,
  focus,
  hint,
  max,
}: {
  /** The surface's id, as the agent named it. */
  id: string;
  lines: readonly SurfaceLine[];
  /** The focused input's key, while the surface has the keys. */
  focus?: string;
  hint: string;
  /** How many of its lines fit. */
  max: number;
}): React.JSX.Element {
  const { shown, above, below } = windowOf(lines, focus, Math.max(1, max));
  return (
    <Box flexDirection="column" flexShrink={0}>
      <Text color={theme.dim} wrap="truncate-end">
        {`  ◆ ${inert(id)}`}
        {above > 0 ? ` · ${above} above` : ''}
        {below > 0 ? ` · ${below} below` : ''}
      </Text>
      {shown.map((l, i) => {
        const on = focus !== undefined && l.focus === focus;
        return (
          <Text
            key={i}
            wrap="truncate-end"
            color={on ? theme.accent : l.dim ? theme.dim : l.button === 'primary' ? theme.accent : undefined}
            bold={on || l.button === 'primary'}
          >
            {'  '}
            {l.text}
          </Text>
        );
      })}
      <Text color={theme.dim} wrap="truncate-end">
        {'  '}
        {hint}
      </Text>
    </Box>
  );
}
