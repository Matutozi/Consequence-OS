// Prints build.html to out/ConsequenceOS-build.pdf: node build-doc/make-pdf.mjs
import path from 'node:path';
import { chromium } from 'playwright';
import { DIR, OUT } from '../lib.mjs';

const browser = await chromium.launch();
const page = await browser.newPage();
await page.goto(`file://${path.join(DIR, 'build-doc/build.html')}`);
await page.evaluate(() => document.fonts.ready);
await page.pdf({
  path: path.join(OUT, 'ConsequenceOS-build.pdf'), preferCSSPageSize: true, printBackground: true, tagged: true,
  displayHeaderFooter: true, headerTemplate: '<span></span>',
  footerTemplate: '<div style="width:100%;font:8px sans-serif;color:#667;text-align:center"><span class="pageNumber"></span> / <span class="totalPages"></span></div>',
});
await browser.close();
