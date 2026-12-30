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
 * cut to what `renderer_to_agent.json` defines. A function the renderer does
 * not implement is the agent's: the processor's `callAgentFunction` goes to
 * the agent, and its `agentFunctionResponse` back into the processor, which
 * settles the call; the answer is shown beside the surfaces. The data models
 * of the surfaces that asked for them (`sendDataModel`) are what
 * `onDataModel` hands the client to send with every message.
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
import { actionOf, createMessage, functionAnswerText, type Json, type UiSurface } from '../client/index.js';

/** What a painted surface was painted from: a new value means paint it again. */
function signature(s: UiSurface): string {
  return `${s.generation}\u0000${JSON.stringify(createMessage(s))}`;
}

export function Surfaces({
  surfaces,
  onAction,
  onCall,
  onDataModel,
}: {
  /** The conversation's surfaces, oldest first. */
  surfaces: readonly UiSurface[];
  /** A press: the surface it was on, and the A2UI `action` message. */
  onAction: (surface: UiSurface, action: Json) => void;
  /** A call for an agent function: the surface, the `callAgentFunction` message; resolves to the `agentFunctionResponse`. */
  onCall?: (surface: UiSurface, call: Json) => Promise<Json>;
  /** Where the client reads the surfaces' data models from (`sendDataModel`), or undefined when they are gone. */
  onDataModel?: (read: (() => Json | undefined) | undefined) => void;
}): React.JSX.Element | null {
  // The handler reads the surfaces as they are when the person acts.
  const latest = useRef({ surfaces, onAction, onCall });
  latest.current = { surfaces, onAction, onCall };
  const [problem, setProblem] = useState<string | null>(null);
  // What the agent functions called from these surfaces answered, newest last.
  const [answers, setAnswers] = useState<string[]>([]);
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
          // The renderer's outbound messages: a call for an agent function
          // goes to the agent, and its answer back into the processor.
          outboundListener: (m) => {
            const call = (m as { callAgentFunction?: { surfaceId?: string; callFunction?: { '@call'?: string } } }).callAgentFunction;
            if (!call) return;
            const s = latest.current.surfaces.find((x) => x.id === call.surfaceId);
            const name = call.callFunction?.['@call'] ?? 'function';
            if (!s || !latest.current.onCall) return;
            void latest.current
              .onCall(s, m as unknown as Json)
              .then((answer) => {
                processor.processMessages([answer] as never);
                setAnswers((a) => [...a.slice(-4), functionAnswerText(name, answer)]);
              })
              .catch((e: unknown) => setAnswers((a) => [...a.slice(-4), `${name}: ${e instanceof Error ? e.message : String(e)}`]));
          },
        },
      ),
    [],
  );
  useEffect(() => () => processor.dispose(), [processor]);
  // The surfaces' data models, as the person left them, for every message.
  useEffect(() => {
    if (!onDataModel) return;
    onDataModel(() => (processor.getRendererDataModel('1.0') as Json | undefined) ?? undefined);
    return () => onDataModel(undefined);
  }, [processor, onDataModel]);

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
      // A surface the clients refuse never reaches the renderer.
      if (s.refused !== undefined || painted.current.has(s.id)) continue;
      out.push(createMessage(s));
      painted.current.set(s.id, signature(s));
    }
    if (out.length > 0) processor.processMessages(out as never);
    setModels(surfaces.map((s) => processor.getSurface(s.id)).filter((m): m is SurfaceModel<ReactCatalogComponent> => m !== undefined));
    // `key` is what the surfaces were painted from.
  }, [key, processor]);

  const refused = surfaces.filter((s) => s.refused !== undefined);
  if (models.length === 0 && refused.length === 0 && problem === null && answers.length === 0) return null;
  return (
    <div className="surfaces">
      {models.map((m) => (
        <div className="surface" key={m.id}>
          <A2uiSurface surface={m} />
        </div>
      ))}
      {refused.map((s) => (
        <div className="row err" key={`refused:${s.id}`}>
          {s.refused}
        </div>
      ))}
      {answers.map((a, i) => (
        <div className="row note" key={`${i}${a}`}>
          {a}
        </div>
      ))}
      {problem !== null ? <div className="row err">the agent's surface could not be drawn: {problem}</div> : null}
    </div>
  );
}
