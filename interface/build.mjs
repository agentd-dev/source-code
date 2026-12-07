// SPDX-License-Identifier: AGPL-3.0-only
// Build the static web UI into dist/web/: one JS bundle + the shell + the styles,
// and the licences of the third-party packages bundled into it.
// The result is deployable to any static host; `bin/serve.mjs` serves it
// locally and names the daemon's endpoint in ./bootstrap.json.
import { build } from 'esbuild';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const LICENSES = 'third-party-licenses.txt';

mkdirSync('dist/web', { recursive: true });
const result = await build({
  entryPoints: ['src/ui/main.tsx'],
  bundle: true,
  format: 'iife',
  outfile: 'dist/web/app.js',
  minify: true,
  metafile: true,
  banner: { js: `/* agentd web UI — AGPL-3.0-only. Bundled third-party packages and their licences: ./${LICENSES} */` },
  define: { 'process.env.NODE_ENV': '"production"' },
  logLevel: 'info',
});
cpSync('public/index.html', 'dist/web/index.html');
cpSync('public/style.css', 'dist/web/style.css');

// Every package the bundle took code from, with its licence text: the
// minified bundle drops the files' own headers, and the official A2UI
// renderer (Apache-2.0) and the rest are redistributed in it.
const packages = new Map();
for (const input of Object.keys(result.metafile.inputs)) {
  const m = input.match(/^(.*node_modules\/((?:@[^/]+\/)?[^/]+))\//);
  if (m) packages.set(m[2], m[1]);
}
const sections = [...packages.entries()]
  .sort(([a], [b]) => a.localeCompare(b))
  .map(([name, dir]) => {
    const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
    const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
    const notice = readdirSync(dir).find((f) => /^notice(\.(md|txt))?$/i.test(f));
    const text = file ? readFileSync(join(dir, file), 'utf8').trim() : `Licence: ${pkg.license} (no licence file in the package)`;
    const extra = notice && existsSync(join(dir, notice)) ? `\n\n${readFileSync(join(dir, notice), 'utf8').trim()}` : '';
    return `${name} ${pkg.version} — ${pkg.license}\n${'-'.repeat(72)}\n${text}${extra}`;
  });
writeFileSync(
  join('dist/web', LICENSES),
  `Third-party packages bundled into the agentd web UI (app.js)\n${'='.repeat(72)}\n\n${sections.join('\n\n\n')}\n`,
);
