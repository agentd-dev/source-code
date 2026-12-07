// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A conversation's A2UI surfaces, drawn by the official A2UI renderer
 * (`@a2ui/react` over `@a2ui/web_core`'s basic catalog, a2ui-project,
 * Apache-2.0) — RFC 0059 §5.4.
 *
 * The client core rebuilds the surfaces from the conversation's tasks on
 * every change (`surfacesOf`); this hands each one to one MessageProcessor
 * as a single `createSurface` (the surface as it stands), and paints it anew
 * only when the agent changed it — so what the person typed survives every
 * other update. A press goes back as the A2UI `action` the renderer reports,
 * cut to what `renderer_to_agent.json` defines.
 *
 * No Markdown renderer is given to the catalog's Text, so it shows text as
 * text: nothing an agent writes becomes HTML here.
 */

/**
 * The basic catalog with its functions formatting in the browser's locale
 * (`navigator.language`; the renderer falls back to `en-US` for one `Intl`
 * does not know).
 */
function localCatalog(): typeof basicCatalog {
  const locale = typeof navigator !== 'undefined' ? navigator.language : undefined;
  return basicCatalog.copyWith({ functions: createBasicCatalogFunctions(locale ? { locale } : {}) });
}
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { A2uiSurface, type ReactCatalogComponent } from '@a2ui/react';
import { MessageProcessor, type ActionPayload, type SurfaceModel } from '@a2ui/web_core';
import { basicCatalog, createBasicCatalogFunctions } from '@a2ui/web_core/catalogs/basic/v1';
import { actionOf, createMessage, type Json, type UiSurface } from '../client/index.js';

/** What a painted surface was painted from: a new value means paint it again. */
function signature(s: UiSurface): string {
  return `${s.generation}\u0000${JSON.stringify(createMessage(s))}`;
}

export function Surfaces({
  surfaces,
  onAction,
}: {
  /** The conversation's surfaces, oldest first. */
  surfaces: readonly UiSurface[];
  /** A press: the surface it was on, and the A2UI `action` message. */
  onAction: (surface: UiSurface, action: Json) => void;
}): React.JSX.Element | null {
  // The handler reads the surfaces as they are when the person acts.
  const latest = useRef({ surfaces, onAction });
  latest.current = { surfaces, onAction };
  const [problem, setProblem] = useState<string | null>(null);
  const processor = useMemo(
    () =>
      new MessageProcessor<ReactCatalogComponent>(
        [localCatalog() as never],
        (p: ActionPayload) => {
          const s = latest.current.surfaces.find((x) => x.id === p.surfaceId);
          if (s) latest.current.onAction(s, actionOf(p));
        },
        {
          reportErrorsOnly: true,
          errorHandler: (e) => setProblem(JSON.stringify(e)),
        },
      ),
    [],
  );
  useEffect(() => () => processor.dispose(), [processor]);

  const painted = useRef(new Map<string, string>());
  const [models, setModels] = useState<SurfaceModel<ReactCatalogComponent>[]>([]);
  const key = surfaces.map(signature).join('\u0001');
  useEffect(() => {
    const want = new Map(surfaces.map((s) => [s.id, s]));
    const out: Json[] = [];
    for (const id of [...painted.current.keys()]) {
      const s = want.get(id);
      if (s && painted.current.get(id) === signature(s)) continue;
      out.push({ version: '1.0', deleteSurface: { surfaceId: id } });
      painted.current.delete(id);
    }
    for (const s of surfaces) {
      if (painted.current.has(s.id)) continue;
      out.push(createMessage(s));
      painted.current.set(s.id, signature(s));
    }
    if (out.length > 0) processor.processMessages(out as never);
    setModels(surfaces.map((s) => processor.getSurface(s.id)).filter((m): m is SurfaceModel<ReactCatalogComponent> => m !== undefined));
    // `key` is what the surfaces were painted from.
  }, [key, processor]);

  if (models.length === 0 && problem === null) return null;
  return (
    <div className="surfaces">
      {models.map((m) => (
        <div className="surface" key={m.id}>
          <A2uiSurface surface={m} />
        </div>
      ))}
      {problem !== null ? <div className="row err">the agent's surface could not be drawn: {problem}</div> : null}
    </div>
  );
}
