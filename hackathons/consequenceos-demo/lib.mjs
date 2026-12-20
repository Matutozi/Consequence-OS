// Shared by demo.mjs and render.mjs.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ffmpeg from 'ffmpeg-static';

export const DIR = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(DIR, '../..');
// A take empties this folder first. DEMO_OUT=out-slay keeps another take's files safe.
export const OUT = path.resolve(DIR, process.env.DEMO_OUT || 'out');
export const FFMPEG = process.env.FFMPEG || ffmpeg;
export const scenes = JSON.parse(fs.readFileSync(path.join(DIR, 'scenes.json'), 'utf8'));

const WORDS_PER_MINUTE = 150;
export const spokenSeconds = (text) => (text.split(/\s+/).length / WORDS_PER_MINUTE) * 60;

// narration/<scene id>.mp3 (or .wav, .m4a), when someone has recorded it.
export function audioFor(id) {
  return ['mp3', 'wav', 'm4a'].map((ext) => path.join(DIR, 'narration', `${id}.${ext}`)).find((f) => fs.existsSync(f)) ?? null;
}

export function audioSeconds(file) {
  const { stderr } = spawnSync(FFMPEG, ['-hide_banner', '-i', file], { encoding: 'utf8' });
  const m = stderr?.match(/Duration: (\d+):(\d+):([\d.]+)/);
  if (!m) throw new Error(`Cannot read the length of ${file}`);
  return Number(m[1]) * 3600 + Number(m[2]) * 60 + Number(m[3]);
}
