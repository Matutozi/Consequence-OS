// Turns the last take (out/) into out/demo.mp4, out/demo.srt and SCRIPT.md.
// Adds narration/<scene id>.mp3|wav|m4a where each scene starts, if present.
// --silent leaves the narration out.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { audioFor, DIR, FFMPEG, OUT, scenes } from './lib.mjs';

const take = JSON.parse(fs.readFileSync(path.join(OUT, 'timings.json'), 'utf8'));

// Each frame stays up until the next one.
const list = ['ffconcat version 1.0'];
take.frames.forEach((f, i) => {
  const until = take.frames[i + 1]?.at ?? take.seconds;
  if (until > f.at) list.push(`file 'frames/${f.file}'`, `duration ${(until - f.at).toFixed(3)}`);
});
list.push(`file 'frames/${take.frames.at(-1).file}'`);
fs.writeFileSync(path.join(OUT, 'frames.ffconcat'), list.join('\n'));

const SILENT = process.argv.includes('--silent'); // picture only, while narration is still being made
const voices = SILENT ? [] : take.scenes.map((s) => ({ ...s, audio: audioFor(s.id) })).filter((s) => s.audio);
if (voices.length && voices.length < take.scenes.length) {
  const silent = take.scenes.filter((s) => !audioFor(s.id)).map((s) => s.id);
  throw new Error(`These scenes have no narration file: ${silent.join(', ')}`);
}
const stale = voices.filter((v) => v.narration !== path.basename(v.audio)).map((v) => v.id);
if (stale.length) throw new Error(`Narration was added after this take, so the timing is off. Run "npm run record" again. (${stale.join(', ')})`);

const args = ['-hide_banner', '-loglevel', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', path.join(OUT, 'frames.ffconcat')];
for (const v of voices) args.push('-i', v.audio);
if (voices.length) {
  const delayed = voices.map((v, i) => `[${i + 1}:a]aresample=48000,adelay=${Math.round((v.start + 0.3) * 1000)}:all=1[a${i}]`);
  args.push('-filter_complex', `${delayed.join(';')};${voices.map((_, i) => `[a${i}]`).join('')}amix=inputs=${voices.length}:normalize=0[a]`,
    '-map', '0:v', '-map', '[a]', '-c:a', 'aac', '-b:a', '160k');
}
args.push('-vf', 'fps=30,format=yuv420p', '-c:v', 'libx264', '-crf', '18', '-preset', 'medium', '-t', String(take.seconds), '-movflags', '+faststart', path.join(OUT, 'demo.mp4'));
const run = spawnSync(FFMPEG, args, { stdio: 'inherit' });
if (run.status !== 0) process.exit(run.status ?? 1);

// Subtitles: each scene's sentences, sharing its time by length.
const stamp = (s) => new Date(Math.round(s * 1000)).toISOString().slice(11, 23).replace('.', ',');
let n = 0;
const srt = [];
for (const s of take.scenes) {
  const say = scenes.find((x) => x.id === s.id).say;
  const lines = say.match(/[^.?!]+[.?!]+/g).map((l) => l.trim());
  const chars = lines.reduce((sum, l) => sum + l.length, 0);
  let at = s.start + 0.3;
  for (const line of lines) {
    const end = at + ((s.end - s.start - 0.6) * line.length) / chars;
    srt.push(`${++n}\n${stamp(at)} --> ${stamp(end)}\n${line}\n`);
    at = end;
  }
}
fs.writeFileSync(path.join(OUT, 'demo.srt'), srt.join('\n'));

const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
fs.writeFileSync(path.join(DIR, 'SCRIPT.md'), [
  '# Narration script', '',
  `Total: ${clock(take.seconds)}. Written by \`npm run render\` from \`scenes.json\`: change the words there, not here.`, '',
  '| Time | On screen | Say | Audio file |', '|---|---|---|---|',
  ...take.scenes.map((s) => {
    const { title, say } = scenes.find((x) => x.id === s.id);
    return `| ${clock(s.start)}–${clock(s.end)} | ${title} | ${say} | \`narration/${s.id}.mp3\` |`;
  }), ''].join('\n'));

console.log(`out/demo.mp4 (${clock(take.seconds)}, ${voices.length ? 'with narration' : 'silent'}), out/demo.srt and SCRIPT.md are ready.`);
